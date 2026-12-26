// Package restore — единый движок восстановления панели из архива для CLI и API.
//
// Контракт (аудит R01–R03 + cross-review):
//   - preflight ДО остановки сервисов (allowlist incl. TLS accept-only, strict
//     path, integrity, schema compat по таблицам/колонкам/типам).
//   - snapshot текущей БД (VACUUM INTO) и identity снимаются ПОСЛЕ успешной
//     quiesce (stop), ДО swap — захватывают все свежие записи, не теряют клиентов.
//   - staged writes в ФС назначения (copy→sibling→atomic rename, cross-FS safe).
//   - journal всех заменённых ресурсов + полный откат на сбое (DB + файлы +
//     restart), errors.Join rollback/restart ошибок. До swap DB не мутируется —
//     при ошибке до/во время stop рестарт без перезаписи DB.
//   - сохранение текущих админов (все поля/операторы) и identity (domain/secret/
//     ssh_port/setup_done/admin_username/admin_pass_bootstrap — всегда, даже
//     пустые → заменяют архивные); очистка всех sessions; не выдумывает
//     admin_password_hash.
//   - file lock (flock) — durable concurrent guard, переживает рестарт панели.
//
// Deps (ServiceRunner/StatusWriter) инъектируются: prod=systemctl+file status,
// test=FakeServiceRunner+memStatus на t.TempDir — без реальных systemctl/БД/ключей.
package restore

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/util"
)

// Deps — внешние зависимости restore. Все пути указывают на ФС назначения.
type Deps struct {
	DBPath         string        // целевой panel.db
	DataDir        string        // каталог данных (tunnel.env, node_key…)
	XrayConfigPath string        // /usr/local/etc/xray/config.json
	XrayBinary     string        // installed local core, never taken from the archive
	CamoDir        string        // /var/www/camo-custom
	Services       ServiceRunner // stop/start/IsActive
	Status         StatusWriter  // running/done/error маркер
}

// Full-server restores require the archived Xray identity and tunnel.
// Offline DB-only tools have no running services to verify.
type serverVerifier interface {
	Verify(path string, panel, core bool) error
}

// ServiceRunner — управление сервисами. Prod: systemctl. Test: FakeServiceRunner.
type ServiceRunner interface {
	IsActive(svc string) (bool, error)
	Stop(services ...string) error
	Start(services ...string) error
}

// StatusWriter — запись статуса restore. Возвращает ошибку записи (Mkdir/WriteFile
// не игнорируются — caller решает, критично ли). Core использует best-effort
// (restore важнее статуса), API проверяет ошибки status-write отдельно.
type StatusWriter interface {
	Write(state, message string) error
}

// FileStatusWriter пишет restore-status.json (prod: /var/lib/xkit-panel).
type FileStatusWriter struct {
	Path string
	Unit string
}

func (w FileStatusWriter) Write(state, message string) error {
	if w.Path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(w.Path), 0755); err != nil {
		return fmt.Errorf("status dir: %w", err)
	}
	doc := map[string]any{"state": state, "message": message}
	if w.Unit != "" {
		doc["unit"] = w.Unit
	}
	if state == "running" {
		doc["started_at"] = time.Now().UTC().Format(time.RFC3339)
	} else {
		doc["finished_at"] = time.Now().UTC().Format(time.RFC3339)
	}
	b, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("status marshal: %w", err)
	}
	return util.WriteFileAtomic(w.Path, b, 0644)
}

// swappedFile — ресурс, заменённый при swap, с резервной копией прежнего dest.
type swappedFile struct {
	dest     string // назначение, которое заменили
	prevPath string // куда сохранили прежний dest ("" — dest не существовал)
}

// Apply — полный restore из архива. Возвращает ошибку при любом сбое; на сбое
// после swap откатывает ВСЕ заменённые ресурсы (DB + файлы) и состояние сервисов,
// errors.Join rollback/restart ошибок. До swap DB не мутируется.
func Apply(archivePath string, deps Deps) error {
	dbPath, err := panelupdate.PanelDBPath(deps.DBPath)
	if err != nil {
		return err
	}
	// В архиве путь может быть относительным; SQLite и lock используют абсолютный.
	lay := LayoutOf(strings.TrimPrefix(deps.DBPath, "./"), deps.DataDir)
	deps.DBPath = dbPath
	// best-effort status (restore важнее статуса; ошибка логируется в err).
	write := func(state, msg string) error {
		if deps.Status != nil {
			if e := deps.Status.Write(state, msg); e != nil {
				// статус не записался — не прерываем restore, но не молчим.
				fmt.Fprintf(os.Stderr, "restore: status write failed: %v\n", e)
				return e
			}
		}
		return nil
	}
	// Acquire before publishing any status: a rejected second invocation must
	// not overwrite the running owner's durable result.
	release, err := acquireRestoreLock(deps.DBPath)
	if err != nil {
		return err
	}
	defer release()
	if err := write("running", "предварительная проверка"); err != nil {
		return fmt.Errorf("initial status: %w", err)
	}
	// preflight: safe extract + validate ДО stop. На сбое — статус error, возврат,
	// сервисы не трогаем, DB не мутируем.
	staging, err := os.MkdirTemp("", "xkit-restore-apply-*")
	if err != nil {
		write("error", "подготовка временных файлов: "+err.Error())
		return err
	}
	defer os.RemoveAll(staging)
	if err := PreflightExtract(archivePath, staging, lay); err != nil {
		write("error", err.Error())
		return err
	}
	if err := ValidateStaging(staging, lay); err != nil {
		write("error", err.Error())
		return err
	}
	// Reading the current identity below also opens the store with migrations.
	if err := checkMigration(deps.DBPath); err != nil {
		write("error", err.Error())
		return err
	}
	verifier, fullServer := deps.Services.(serverVerifier)
	if fullServer {
		if err := CheckServer(staging, lay, deps.XrayBinary); err != nil {
			write("error", err.Error())
			return err
		}
	}
	// Verify durable recovery capacity before affecting service availability.
	safety := deps.DBPath + ".restore-safety"
	if err := snapshotDB(deps.DBPath, safety); err != nil {
		write("error", "создание резервной копии: "+err.Error())
		return fmt.Errorf("safety snapshot before stop: %w", err)
	}
	// состояние сервисов до stop (рестарт только тех, что были активны).
	activePanel, err := serviceActive(deps.Services, "xkit-panel")
	if err != nil {
		write("error", err.Error())
		return err
	}
	activeXray, err := serviceActive(deps.Services, "xray")
	if err != nil {
		write("error", err.Error())
		return err
	}
	// A pre-swap failure never rewrites the still-current database, but service
	// recovery failures must remain visible alongside the initiating failure.
	failBeforeSwap := func(reason error) error {
		if recoveryErr := restartActive(deps.Services, activePanel, activeXray); recoveryErr != nil {
			reason = errors.Join(reason, fmt.Errorf("восстановление работы служб: %w", recoveryErr))
		}
		if statusErr := write("error", reason.Error()); statusErr != nil {
			reason = errors.Join(reason, fmt.Errorf("failure status: %w", statusErr))
		}
		return reason
	}
	// quiesce: stop. При ошибке stop данные ещё НЕ мутированы.
	write("running", "остановка служб")
	if err := deps.Services.Stop("xkit-panel", "xray"); err != nil {
		return failBeforeSwap(fmt.Errorf("остановка служб: %w", err))
	}
	// snapshot текущей БД ПОСЛЕ успешной quiesce (VACUUM INTO — атомарный,
	// захватывает все свежие записи). До swap DB не мутирован.
	if err := snapshotDB(deps.DBPath, safety); err != nil {
		return failBeforeSwap(fmt.Errorf("создание резервной копии: %w", err))
	}
	// identity снимаем с quiesced DB (те же данные, что в safety).
	identity, err := readIdentity(deps.DBPath)
	if err != nil {
		return failBeforeSwap(fmt.Errorf("чтение данных панели: %w", err))
	}
	// journal + swap. dbSwapped — откатывать DB только если swap DB состоялся.
	var journal []swappedFile
	dbSwapped := false
	restartAttempted := false
	// A failed multi-unit start may have activated one unit. Never overwrite
	// live SQLite/config files during recovery; retain the safety copies if a
	// second quiesce fails so an operator can recover without further damage.
	rollback := func(reason string) error {
		if restartAttempted {
			if err := deps.Services.Stop("xkit-panel", "xray"); err != nil {
				err = fmt.Errorf("%s; не удалось остановить службы для отката (резервные копии сохранены): %w", reason, err)
				write("error", err.Error())
				return err
			}
		}
		var errs []error
		if dbSwapped {
			if e := rollbackDB(deps.DBPath, safety); e != nil {
				errs = append(errs, e)
			}
		}
		if e := rollbackFiles(journal); e != nil {
			errs = append(errs, e)
		}
		if e := restartActive(deps.Services, activePanel, activeXray); e != nil {
			errs = append(errs, fmt.Errorf("перезапуск служб: %w", e))
		}
		msg := reason
		if len(errs) > 0 {
			msg = reason + " (ошибки отката: " + errors.Join(errs...).Error() + ")"
		}
		write("error", msg)
		return fmt.Errorf("%s", msg)
	}
	// staged writes + swap (cross-FS safe: copy→sibling→atomic rename).
	if err := swapFiles(staging, deps, lay, &journal, &dbSwapped); err != nil {
		return rollback("замена файлов: " + err.Error())
	}
	// migrate (идемпотентные миграции текущего бинарника дополнят недостающее).
	if err := migrateDB(deps.DBPath); err != nil {
		return rollback("обновление структуры базы данных: " + err.Error())
	}
	// восстановить текущих админов (все поля/операторы) из safety + identity
	// (всегда, даже пустые → заменяют архивные) + clear sessions.
	if err := restoreAuth(deps.DBPath, safety, identity); err != nil {
		return rollback("восстановление данных для входа: " + err.Error())
	}
	// restart только активных (не включаем изначально выключенный сервис).
	write("running", "перезапуск служб")
	restartAttempted = true
	if err := restartActive(deps.Services, activePanel, activeXray); err != nil {
		return rollback("перезапуск служб: " + err.Error())
	}
	// systemctl start may succeed before either service is ready. Keep the
	// rollback journal until the production runner confirms readiness.
	if fullServer && (activePanel || activeXray) {
		write("running", "проверка служб")
		if err := verifier.Verify(deps.DBPath, activePanel, activeXray); err != nil {
			return rollback("не удалось проверить службы после восстановления: " + err.Error())
		}
	}
	if err := write("done", "восстановление завершено"); err != nil {
		return fmt.Errorf("data restored and services running, but final status failed (safety copies retained): %w", err)
	}
	cleanupPrev(journal)
	return nil
}

// ValidateServerFiles runs before service stop, including on older archives.
func ValidateServerFiles(staging string, lay Layout) error {
	for _, name := range []string{lay.Xray, lay.Tunnel} {
		info, err := os.Stat(filepath.Join(staging, name))
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("неполный архив: отсутствует или пуст %s", filepath.Base(name))
		}
	}
	return ValidateNodeKey(staging, lay)
}

func ValidateNodeKey(staging string, lay Layout) error {
	if len(lay.Keys) == 0 {
		return errors.New("node_key: invalid layout")
	}
	p := filepath.Join(staging, lay.Keys[0])
	info, err := os.Stat(p)
	if os.IsNotExist(err) {
		return store.ValidateSnapshotKey(filepath.Join(staging, lay.DB), nil)
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > 65536 {
		return errors.New("node_key: invalid file")
	}
	key, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	return store.ValidateSnapshotKey(filepath.Join(staging, lay.DB), key)
}

// serviceActive refuses to infer an inactive service from an unknown state.
func serviceActive(s ServiceRunner, svc string) (bool, error) {
	if s == nil {
		return false, errors.New("restore service runner is not configured")
	}
	ok, err := s.IsActive(svc)
	if err != nil {
		return false, fmt.Errorf("проверка службы %s: %w", svc, err)
	}
	return ok, nil
}

// restartActive запускает только сервисы, которые были активны до restore.
func restartActive(s ServiceRunner, panel, xray bool) error {
	if s == nil {
		return nil
	}
	var started []string
	if xray {
		started = append(started, "xray")
	}
	if panel {
		started = append(started, "xkit-panel")
	}
	if len(started) == 0 {
		return nil
	}
	return s.Start(started...)
}

// snapshotDB — VACUUM INTO: атомарный консистентный снапшот (без checkpoint+copy
// гонки и без чтения сырого .db при живом -wal). src — текущая БД, dst — safety.
func snapshotDB(src, dst string) error { return store.SnapshotFile(src, dst) }

// rollbackDB восстанавливает safety-снапшот поверх dbPath и убирает stale WAL/SHM.
func rollbackDB(dbPath, safety string) error {
	if _, err := os.Stat(safety); err != nil {
		return nil // safety нет — откатывать нечего (не должно случиться после snapshot)
	}
	os.Remove(dbPath + "-wal")
	os.Remove(dbPath + "-shm")
	if err := copyFile(safety, dbPath); err != nil {
		return fmt.Errorf("откат базы данных %s: %w", dbPath, err)
	}
	os.Remove(dbPath + "-wal")
	os.Remove(dbPath + "-shm")
	return nil
}

// rollbackFiles восстанавливает прежние dest из prevPath (обратный порядок).
// dest без prevPath (не существовал до swap) — удаляем swap-внесённое.
func rollbackFiles(journal []swappedFile) error {
	var errs []error
	for i := len(journal) - 1; i >= 0; i-- {
		j := journal[i]
		if j.prevPath != "" {
			if err := copyFile(j.prevPath, j.dest); err != nil {
				errs = append(errs, fmt.Errorf("восстановление файла %s при откате: %w", j.dest, err))
			}
		} else {
			if err := os.Remove(j.dest); err != nil && !os.IsNotExist(err) {
				errs = append(errs, fmt.Errorf("удаление файла %s при откате: %w", j.dest, err))
			}
		}
	}
	return errors.Join(errs...)
}

// cleanupPrev удаляет временные prev-копии после успешного restore.
func cleanupPrev(journal []swappedFile) {
	for _, j := range journal {
		if j.prevPath != "" {
			os.Remove(j.prevPath)
		}
	}
}

// swapFiles — staged writes в ФС назначения: copy каждого файла в sibling-стейдж
// (та же ФС, что dest), fsync, atomic rename → dest; прежний dest бэкапится в
// journal для отката. cross-FS безопасен (copy, не rename через ФС). DB свапается
// отдельно (откат через safety, не через prev). TLS не переносится (accept-only).
func swapFiles(staging string, deps Deps, lay Layout, journal *[]swappedFile, dbSwapped *bool) error {
	swap := func(src, dst string, mode os.FileMode) error {
		return stageSwapJournal(src, dst, mode, journal)
	}
	// DB — отдельный swap (откат через safety snapshot, не prev).
	srcDB := filepath.Join(staging, lay.DB)
	if _, err := os.Stat(srcDB); err != nil {
		return fmt.Errorf("panel.db отсутствует в staging (preflight пропустил?)")
	}
	if err := swapDBFile(srcDB, deps.DBPath); err != nil {
		return fmt.Errorf("%s: %w", lay.DB, err)
	}
	*dbSwapped = true
	os.Remove(deps.DBPath + "-wal") // stale WAL/SHM от старой БД — новая самодостаточна
	os.Remove(deps.DBPath + "-shm")
	// xray config
	if src := filepath.Join(staging, lay.Xray); pathExists(src) {
		if err := swap(src, deps.XrayConfigPath, 0600); err != nil {
			return fmt.Errorf("%s: %w", lay.Xray, err)
		}
	}
	// tunnel.env
	if src := filepath.Join(staging, lay.Tunnel); pathExists(src) {
		if err := swap(src, filepath.Join(deps.DataDir, "tunnel.env"), 0600); err != nil {
			return fmt.Errorf("%s: %w", lay.Tunnel, err)
		}
	}
	// node keys
	for _, k := range lay.Keys {
		if src := filepath.Join(staging, k); pathExists(src) {
			if err := swap(src, filepath.Join(deps.DataDir, filepath.Base(k)), 0600); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
		}
	}
	// camo-custom — дерево
	camoSrc := filepath.Join(staging, lay.CamoDir)
	if pathExists(camoSrc) {
		if err := os.MkdirAll(deps.CamoDir, 0755); err != nil {
			return fmt.Errorf("camo dir: %w", err)
		}
		if err := swapCamo(camoSrc, deps.CamoDir, journal); err != nil {
			return fmt.Errorf("camo: %w", err)
		}
	}
	return nil
}

// swapDBFile: copy src(archive DB) → dbPath+".restore-new", rename → dbPath.
// Прежний dbPath НЕ бэкапится в journal (откат DB через safety snapshot).
func swapDBFile(src, dbPath string) error {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
		return fmt.Errorf("mkdir parent: %w", err)
	}
	staging := dbPath + ".restore-new"
	if err := copyFileSynced(src, staging, 0600); err != nil {
		return fmt.Errorf("stage copy: %w", err)
	}
	if err := os.Rename(staging, dbPath); err != nil {
		os.Remove(staging)
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}

func swapCamo(src, dst string, journal *[]swappedFile) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0755)
		}
		return stageSwapJournal(p, target, 0644, journal)
	})
}

// stageSwapJournal: прежний dest → prevPath (бэкап для отката), copy src→sibling,
// fsync, atomic rename → dest. Запись в journal.
func stageSwapJournal(src, dst string, mode os.FileMode, journal *[]swappedFile) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return fmt.Errorf("mkdir parent: %w", err)
	}
	prevPath := ""
	if pathExists(dst) {
		prevPath = dst + ".restore-prev"
		if err := copyFile(dst, prevPath); err != nil {
			return fmt.Errorf("backup prev: %w", err)
		}
	}
	staging := dst + ".restore-new"
	if err := copyFileSynced(src, staging, mode); err != nil {
		return fmt.Errorf("stage copy: %w", err)
	}
	if err := os.Rename(staging, dst); err != nil {
		os.Remove(staging)
		return fmt.Errorf("rename: %w", err)
	}
	*journal = append(*journal, swappedFile{dest: dst, prevPath: prevPath})
	return nil
}

func copyFileSynced(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	return out.Close()
}

func copyFile(src, dst string) error {
	return copyFileSynced(src, dst, 0600)
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// acquireRestoreLock — эксклюзивный non-blocking flock на lock-файл рядом с БД.
// Durable: держится пока жив fd (процесс). Переживает рестарт панели — вторая
// линия guard против concurrent restore (API running-флаг теряется при рестарте).
func acquireRestoreLock(dbPath string) (func(), error) {
	lockPath := dbPath + ".restore.lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("lock file: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("restore уже выполняется: %w", err)
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

// migrateDB открывает БД (применяет идемпотентные миграции текущего бинарника).
func migrateDB(dbPath string) error {
	st, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	return st.Close()
}

// identityKeys — host-identity и auth-bootstrap настройки, которые остаются
// ТЕКУЩИМИ при restore (всегда, даже пустые → заменяют архивные). admin_username
// и admin_pass_bootstrap важны: main.go bootstrap иначе может сбросить пароль
// даже после копирования admins. admin_password_hash НЕ входит (не существует).
var identityKeys = []string{
	"secret_path", "domain", "ssh_port", "setup_done",
	"admin_username", "admin_pass_bootstrap",
}

func readIdentity(dbPath string) (map[string]string, error) {
	st, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	out := map[string]string{}
	for _, k := range identityKeys {
		out[k] = st.GetSetting(k, "")
	}
	// Protection belongs to the installation. Do not silently downgrade it
	// by importing a snapshot from before encryption was enabled.
	admin, pinned, err := store.BackupRecipient(st.DB())
	if err != nil {
		return nil, err
	}
	out["backup_recipient"] = pinned
	var key, enabled, send string
	if err := st.DB().QueryRow(`SELECT COALESCE((SELECT value FROM settings WHERE key='backup_protection'),''),COALESCE((SELECT value FROM settings WHERE key='backup_enabled'),'0'),COALESCE((SELECT value FROM settings WHERE key='backup_tg_send'),'0')`).Scan(&key, &enabled, &send); err != nil {
		return nil, err
	}
	if key != "" || strings.HasPrefix(enabled, "protected:") || strings.HasPrefix(send, "protected:") {
		out["backup_protection"] = key
		out["backup_enabled"] = enabled
		out["backup_tg_send"] = send
	}
	out["previous_admin"] = admin
	out["previous_send"] = send
	return out, nil
}

// restoreAuth: переносит ТЕКУЩИХ админов (все поля/операторы) из safety в dst,
// восстанавливает identity-настройки (ВСЕГДА — пустое текущее тоже заменяет
// архивное, иначе auth/domain из архива проникает), очищает ВСЕ sessions.
func restoreAuth(dbPath, safety string, identity map[string]string) error {
	st, err := store.Open(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	// admins: все строки из safety → dst (DELETE + INSERT всех полей).
	if err := copyTableRows(safety, st.DB(), "admins"); err != nil {
		return fmt.Errorf("copy admins: %w", err)
	}
	// identity настройки — текущие (всегда, даже пустые → затирают архивные).
	for _, k := range identityKeys {
		if err := st.SetSetting(k, identity[k]); err != nil {
			return err
		}
	}
	for _, k := range []string{"backup_enabled", "backup_tg_send", "backup_protection", "backup_recipient"} {
		if v, ok := identity[k]; ok {
			if err = st.SetSetting(k, v); err != nil {
				return err
			}
		}
	}
	// Do not attribute another machine's delivery or verification to this host.
	admin, confirmed := st.BackupRecipient()
	if !confirmed || admin != identity["previous_admin"] || strings.TrimPrefix(identity["previous_send"], "protected:") != "1" {
		flag := "0"
		if st.GetSetting("backup_protection", "") != "" {
			flag = "protected:0"
		}
		if err = st.SetSetting("backup_tg_send", flag); err != nil {
			return err
		}
	}
	for _, k := range []string{"backup_last", "backup_tg_last", "backup_tg_failed"} {
		if err = st.SetSetting(k, "0"); err != nil {
			return err
		}
	}
	// Даже пустой архив — не чистая установка. Не возобновляем чужой черновик.
	if err := st.SetSetting("wizard_progress", ""); err != nil {
		return err
	}
	if err := st.SetSetting("wizard_done", "1"); err != nil {
		return err
	}
	// sessions: очистить полностью (никаких архивных/текущих cookie после restore).
	if _, err := st.DB().Exec(`DELETE FROM sessions`); err != nil {
		return fmt.Errorf("clear sessions: %w", err)
	}
	return nil
}

// copyTableRows копирует все строки (все колонки) таблицы из src-файла в dst DB:
// DELETE из dst, INSERT каждой строки. Сохраняет всех операторов со всеми полями.
func copyTableRows(srcDBPath string, dst *sql.DB, table string) error {
	src, err := sql.Open("sqlite", "file:"+srcDBPath+"?mode=ro&_pragma=busy_timeout(2000)")
	if err != nil {
		return err
	}
	defer src.Close()
	cols, err := tableColumnsInfoDB(src, table)
	if err != nil {
		return err
	}
	if len(cols) == 0 {
		return fmt.Errorf("таблица %s без колонок в safety", table)
	}
	if _, err := dst.Exec(fmt.Sprintf("DELETE FROM %s", quoteIdent(table))); err != nil {
		return err
	}
	placeholders := make([]string, len(cols))
	for i := range placeholders {
		placeholders[i] = "?"
	}
	colNames := make([]string, len(cols))
	for i, c := range cols {
		colNames[i] = c.Name
	}
	colList := strings.Join(colNames, ",")
	insSQL := fmt.Sprintf("INSERT INTO %s(%s) VALUES(%s)", quoteIdent(table), colList, strings.Join(placeholders, ","))
	selSQL := fmt.Sprintf("SELECT %s FROM %s", colList, quoteIdent(table))
	rows, err := src.Query(selSQL)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		args := make([]any, len(vals))
		for i, v := range vals {
			if b, ok := v.([]byte); ok {
				args[i] = string(b)
			} else {
				args[i] = v
			}
		}
		if _, err := dst.Exec(insSQL, args...); err != nil {
			return err
		}
	}
	return rows.Err()
}
