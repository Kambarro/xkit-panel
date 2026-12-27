// restore_api.go — восстановление панели из архива через UI.
// POST /api/restore/analyze — multipart upload, безопасный preflight, отчёт.
// POST /api/restore/apply — запуск восстановления (opaque token, не путь).
// GET  /api/restore/status — прогресс/результат (running/done/error).
//
// R01: restore запускается отдельным transient systemd unit (systemd-run, своя
// cgroup) — stop xkit-panel НЕ убивает restore. Успех запуска проверяется ДО HTTP
// ok. R03: apply принимает только preflight-проверенный staged архив, связанный
// opaque token+hash; concurrent jobs запрещены. Единая механика restore.Apply
// используется и CLI, и API-запущенным job.
package api

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/systemapi"
	"io"
	"mime/multipart"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/restore"
	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/util"
)

const restoreMaxSize = 128 << 20 // 128 МБ сжатого

// ---- token store + concurrent guard ----
// analyze складирует preflight-проверенный архив и выдаёт opaque token; apply
// принимает ТОЛЬКО token (не произвольный путь) и сверяет hash staged-файла.
type pendingArchive struct {
	unlocked *os.File
	unit     string
	path     string
	hash     string
	created  time.Time
}

var (
	pendingMu sync.Mutex
	pending   = map[string]pendingArchive{}
	runMu     sync.Mutex
	running   bool
)

const tokenTTL = 10 * time.Minute

// maxPending — потолок одновременно staged архивов (защита от исчерпания /tmp).
// При превышении evict oldest (вместе с TTL-cleanup).
const maxPending = 8

// statusFilePath — путь restore-status.json. Пустой → вычисляется рядом с БД
// (XKIT_DB-aware, CLI пишет туда же). Тесты переопределяют непустым значением.
var statusFilePath = ""

// restoreDBPath — целевая БД restore (XKIT_DB или default). CLI и API держат
// общий путь → общий lock-файл и общий status-файл рядом с БД.
func restoreDBPath() string {
	dbPath := os.Getenv("XKIT_DB")
	if dbPath == "" {
		dbPath = "/var/lib/xkit-panel/panel.db"
	}
	return dbPath
}

// defaultStatusFilePath — restore-status.json рядом с БД (custom XKIT_DB →
// status живёт там же, куда пишет CLI job, унаследовавший XKIT_DB).
func defaultStatusFilePath() string {
	return filepath.Join(filepath.Dir(restoreDBPath()), "restore-status.json")
}

// resolvedStatusFilePath — statusFilePath если задан (тесты), иначе рядом с БД.
func resolvedStatusFilePath() string {
	if statusFilePath != "" {
		return statusFilePath
	}
	return defaultStatusFilePath()
}

// restoreJobArgs — аргументы systemd-run для запуска restore отдельным transient
// unit. --property=Type=exec: systemd считает unit активным ТОЛЬКО после успешного
// exec — systemd-run вернёт ошибку если бинарник не запустился (readiness, не
// простой Type=simple который рапортует успех до exec). --collect убирает unit
// после завершения. unit (из package-level launchUnit, выставляется restoreApply)
// — уникальный идентификатор job: --unit= и --setenv=XKIT_RESTORE_UNIT (CLI
// status writer читает его и пишет в durable JSON). Тест: restoreJobArgs содержит
// Type=exec + exec path + restore + setenv unit.
func restoreJobArgs(stagedArchive string) []string {
	execPath, err := os.Executable()
	if err != nil {
		execPath = "xkit-panel"
	}
	unit := launchUnit
	args := []string{
		"--unit=" + unit,
		"--collect",
		"--property=Type=exec", // readiness: active только после успешного exec
	}
	if db := os.Getenv("XKIT_DB"); db != "" {
		args = append(args, "--setenv=XKIT_DB="+db)
	}
	// unit durable: CLI job (xkit-panel restore) читает XKIT_RESTORE_UNIT и
	// передаёт в FileStatusWriter.Unit → каждый core write содержит unit.
	args = append(args, "--setenv=XKIT_RESTORE_UNIT="+unit, execPath, "restore", stagedArchive)
	return args
}

// launchUnit — уникальный unit-идентификатор текущего запускаемого job. Выставляет
// restoreApply ДО writeStatus+launch; restoreJobArgs встраивает его в --unit= и
// --setenv=. Сигнатура restoreJobLauncher сохранена (1-arg seam) — unit течёт через
// эту переменную, а не через параметр. Guard running/lock сериализует apply →
// конкурентной перезаписи нет.
var launchUnit string

// newRestoreUnit — уникальное каноническое unit-имя (xkit-restore-<nanos>).
// Валидируется restoreUnitRe; systemd-run --unit принимает этот шаблон.
func newRestoreUnit() string {
	return fmt.Sprintf("xkit-restore-%d", time.Now().UnixNano())
}

// restoreJobLauncher запускает restore отдельным transient systemd unit (своя
// cgroup — R01: stop xkit-panel НЕ убивает restore-процесс). prod=systemd-run;
// тесты подменяют функцию. Возвращает ошибку если ЗАПУСК не удался — HTTP не
// отвечает ok при сбое запуска (нет ложного успеха). Type=exec → exec-failure
// тоже детектится (systemd-run ждёт result start up).
var restoreJobLauncher = func(stagedArchive string) error {
	out, err := exec.Command("systemd-run", restoreJobArgs(stagedArchive)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemd-run: %w: %s", err, out)
	}
	return nil
}

// restoreAnalyze — POST /api/restore/analyze (multipart upload).
// Безопасный preflight (allowlist, integrity, schema) ДО любого применения;
// has_db=true только если БД валидна и совместима (не мусор/не новее).
func (s *Server) restoreAnalyze(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.auth != nil && (!s.requireOwnerSession(w, r) || !samePanelOrigin(w, r)) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, restoreMaxSize+(1<<20))
	if err := r.ParseMultipartForm(4 << 20); err != nil {
		http.Error(w, "архив слишком большой (лимит 128 МБ)", 413)
		return
	}
	defer r.MultipartForm.RemoveAll()
	var file io.ReadCloser
	var err error
	local := r.PostForm.Get("local")
	name := local
	if local != "" {
		if s.backupMgr == nil || s.backupDir == "" || len(r.MultipartForm.File) != 0 {
			http.Error(w, "источник недоступен", 400)
			return
		}
		file, err = backup.OpenArchive(s.backupDir, local)
	} else {
		var header *multipart.FileHeader
		file, header, err = r.FormFile("archive")
		if err == nil {
			name = header.Filename
		}
	}
	if err != nil {
		http.Error(w, "копия недоступна", 400)
		return
	}
	defer file.Close()
	tmpArchive, err := os.CreateTemp("", "xkit-restore-upload-*.tar.gz")
	if err != nil {
		http.Error(w, "tmp: "+err.Error(), 500)
		return
	}
	if n, err := io.Copy(tmpArchive, io.LimitReader(file, restoreMaxSize+1)); err != nil || n > restoreMaxSize {
		tmpArchive.Close()
		os.Remove(tmpArchive.Name())
		http.Error(w, "не удалось прочитать архив до 128 МБ", 400)
		return
	}
	if err := tmpArchive.Close(); err != nil {
		os.Remove(tmpArchive.Name())
		http.Error(w, "stage: "+err.Error(), 500)
		return
	}
	staged := false
	var unlocked *os.File
	defer func() {
		if !staged {
			if unlocked != nil {
				unlocked.Close()
			}
			os.Remove(tmpArchive.Name())
		}
	}()

	// preflight: safe extract + validate (integrity + schema compat + manifest).
	// На мусоре/новой схеме — ошибка, has_db=true не возвращается.
	// Layout = где backup.Create кладёт ресурсы (dbPath из env/default).
	dbPath := os.Getenv("XKIT_DB")
	if dbPath == "" {
		dbPath = "/var/lib/xkit-panel/panel.db"
	}
	lay := restore.LayoutOf(dbPath, filepath.Dir(dbPath))
	staging, err := os.MkdirTemp("", "xkit-restore-analyze-*")
	if err != nil {
		http.Error(w, "staging: "+err.Error(), 500)
		return
	}
	defer os.RemoveAll(staging)
	archivePath := tmpArchive.Name()
	unlocked, err = backup.Unlock(archivePath, r.PostForm.Get("password"))
	if errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EDQUOT) {
		http.Error(w, "Недостаточно места для распаковки архива", http.StatusInsufficientStorage)
		return
	}
	if errors.Is(err, backup.ErrPassword) || errors.Is(err, backup.ErrUnlock) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(422)
		json.NewEncoder(w).Encode(map[string]bool{"password_required": true})
		return
	}
	if err != nil {
		http.Error(w, "не удалось прочитать архив", 400)
		return
	}
	if unlocked != nil {
		archivePath = backup.UnlockedPath(unlocked)
	}
	// Only invalidate a matching receipt after unlocking. A missing or wrong
	// password does not mean that a known-good file is incompatible.
	var localHash string
	if local != "" {
		localHash, err = backup.FileDigest(tmpArchive.Name())
		if err != nil || s.backupMgr.RevokeCheck(local, localHash) != nil {
			http.Error(w, "не удалось обновить отметку проверки", 500)
			return
		}
	}
	if err := restore.PreflightExtract(archivePath, staging, lay); err != nil {
		http.Error(w, "архив невалиден: "+err.Error(), 400)
		return
	}
	if err := restore.ValidateStaging(staging, lay); err != nil {
		http.Error(w, "архив невалиден: "+err.Error(), 400)
		return
	}

	if err := restore.ValidateNodeKey(staging, lay); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	report := buildRestoreReport(staging, s, lay)
	report["archive_name"] = name
	report["encrypted"] = unlocked != nil
	binary := ""
	if s.backupMgr != nil && s.backupMgr.HasVerifier() {
		binary = "/usr/local/bin/xray"
	}
	if err := restore.CheckServer(staging, lay, binary); err != nil {
		report["ready"] = false
		report["reason"] = err.Error()
		httpx.WriteJSON(w, report)
		return
	}
	report["ready"] = true

	if local != "" {
		if s.backupMgr.RecordCheck(local, localHash) != nil {
			http.Error(w, "копия изменилась во время проверки", 409)
			return
		}
	}
	if r.PostForm.Get("verify") == "1" {
		httpx.WriteJSON(w, report)
		return
	}
	// Hold a private descriptor through confirmation. A crash or restart must
	// not leave a named copy in the temporary directory.
	if unlocked == nil {
		unlocked, err = os.Open(tmpArchive.Name())
		if err != nil {
			http.Error(w, "временный архив недоступен", 500)
			return
		}
		archivePath = backup.UnlockedPath(unlocked)
	}
	if err = os.Remove(tmpArchive.Name()); err != nil {
		http.Error(w, "ошибка защиты временного архива", 500)
		return
	}
	hash, err := backup.FileDigest(archivePath)
	if err != nil {
		http.Error(w, "ошибка проверки файла", 500)
		return
	}
	token := newToken()
	// Клиент знает ожидаемый unit до apply, даже если ответ потеряется.
	unit := newRestoreUnit()
	runMu.Lock()
	defer runMu.Unlock()
	pendingMu.Lock()
	// capacity: слишком много staged архивов — evict oldest (защита /tmp).
	if len(pending) >= maxPending {
		var oldestTok string
		var oldestT time.Time
		for t, p := range pending {
			if oldestTok == "" || p.created.Before(oldestT) {
				oldestTok, oldestT = t, p.created
			}
		}
		if oldestTok != "" {
			pending[oldestTok].release()
			delete(pending, oldestTok)
		}
	}
	staged = true
	pending[token] = pendingArchive{unit: unit, path: archivePath, unlocked: unlocked, hash: hash, created: time.Now()}
	time.AfterFunc(tokenTTL, func() {
		runMu.Lock()
		defer runMu.Unlock()
		pendingMu.Lock()
		defer pendingMu.Unlock()
		if p, ok := pending[token]; ok {
			p.release()
			delete(pending, token)
		}
	})
	// cleanup expired staged archives (deferred GC).
	for t, p := range pending {
		if time.Since(p.created) > tokenTTL {
			p.release()
			delete(pending, t)
		}
	}
	pendingMu.Unlock()

	// wire key archive_path сохранён, но значение — opaque token,
	// не filesystem path: apply не принимает произвольный путь.
	report["archive_path"] = token
	report["unit"] = unit
	httpx.WriteJSON(w, report)
}

// restoreApply — POST /api/restore/apply {archive_path: token}.
// Token → staged+проверенный архив; hash binding; concurrent guard; запуск через
// systemd-run (своя cgroup). Успех запуска проверяется ДО HTTP ok.
func (s *Server) restoreApply(w http.ResponseWriter, r *http.Request) {
	if s.auth != nil && !s.requireOwnerJSON(w, r) {
		return
	}
	var body struct {
		ArchivePath string `json:"archive_path"`
		Unit        string `json:"unit"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ArchivePath == "" {
		http.Error(w, "archive_path обязателен", 400)
		return
	}
	// Не допускаем второй apply между проверкой токена и его погашением.
	if !runMu.TryLock() {
		http.Error(w, "восстановление уже запущено", 409)
		return
	}
	defer runMu.Unlock()
	// resolve opaque token → staged verified archive (expired/reused → reject).
	pendingMu.Lock()
	pa, ok := pending[body.ArchivePath]
	if !ok || time.Since(pa.created) > tokenTTL {
		if ok {
			pa.release()
			delete(pending, body.ArchivePath)
		}
		pendingMu.Unlock()
		http.Error(w, "токен истёк или неизвестен — загрузите архив заново", 410)
		return
	}
	pendingMu.Unlock()
	// Старые клиенты не присылают unit. Имя для systemd берём только с сервера.
	if body.Unit != "" && body.Unit != pa.unit {
		http.Error(w, "архив не соответствует операции", 409)
		return
	}
	// hash binding: staged файл не подменён.
	hash, err := backup.FileDigest(pa.path)
	if err != nil {
		http.Error(w, "staged архив не найден — загрузите заново", 410)
		return
	}
	if hash != pa.hash {
		http.Error(w, "staged архив изменён — загрузите заново", 410)
		return
	}
	// Durable lock guard (переживает рестарт панели): предыдущий core job мог
	// остаться жив после рестарта панели — in-memory running=false, но flock
	// рядом с БД ещё занят. Read-only probe (без создания файла) отклоняет 409
	// ДО любого status/launcher изменения, даже если status поддельно done/error.
	if restore.RestoreLockHeld(restoreDBPath()) {
		http.Error(w, "восстановление уже выполняется (lock занят)", 409)
		return
	}
	// При гибели unit до stop панель выживает, а вкладка могла не опросить /status.
	if running && !previousRestoreFinished() {
		http.Error(w, "восстановление уже запущено", 409)
		return
	}
	running = true
	// unit — уникальный durable идентификатор job: пишется в status JSON при
	// каждом write (running и error-on-launch-failure) и передаётся launcher
	// через launchUnit (--setenv=XKIT_RESTORE_UNIT). CLI job читает env и пишет
	// тот же unit. Сигнатура launcher сохранена (1-arg seam).
	unit := pa.unit
	if unit == "" {
		unit = newRestoreUnit()
	}
	// БД будет заменена. Сохраняем только unit подтверждённого мастера, не токен.
	if body.Unit != "" {
		if err := util.WriteFileAtomic(resolvedStatusFilePath()+".wizard", []byte(unit), 0600); err != nil {
			running = false
			http.Error(w, "не удалось сохранить операцию восстановления", 500)
			return
		}
	}
	launchUnit = unit
	// running-статус до запуска (UI видит running сразу). Ошибка записи статуса →
	// 5xx без запуска (нельзя запустить restore, не имея возможности сообщить ход).
	if err := writeStatusFile(`{"state":"running","unit":"` + unit + `"}`); err != nil {
		running = false
		http.Error(w, "status write: "+err.Error(), 500)
		return
	}
	// launch via systemd-run (transient unit, own cgroup — R01).
	if err := restoreJobLauncher(pa.path); err != nil {
		running = false
		// Ручной повтор старым клиентом не должен подменять результат этого unit.
		pendingMu.Lock()
		if _, ok := pending[body.ArchivePath]; ok {
			pa.unit = newRestoreUnit()
			pending[body.ArchivePath] = pa
		}
		pendingMu.Unlock()
		writeStatusFile(`{"state":"error","unit":"` + unit + `","message":"запуск не удался: ` + jsonEscape(err.Error()) + `"}`)
		http.Error(w, "запуск restore не удался: "+err.Error(), 500)
		return
	}
	// token одноразовый: после успешного launch — consume (повторное использование → 410).
	pendingMu.Lock()
	delete(pending, body.ArchivePath)
	pendingMu.Unlock()
	time.AfterFunc(tokenTTL, pa.release)
	// running сбросится когда панель перезапустится (процесс умирает); status file
	// покажет done/error после завершения transient job. При job-failure без stop
	// status=error снимет stale running при следующем apply.
	httpx.WriteJSON(w, map[string]any{"ok": true, "unit": unit, "message": "восстановление запущено, панель перезапустится"})
}

const restoreResultTTL = 5 * time.Minute

// wizardRestoreUnit не переносит в мастер старые ошибки CLI или других загрузок.
// Итог можно увидеть и после повторного входа, в том же окне, что у /status.
func wizardRestoreUnit() string {
	path := resolvedStatusFilePath()
	marker, err := os.ReadFile(path + ".wizard")
	if err != nil || !restoreUnitRe.Match(marker) {
		return ""
	}
	data, err := os.ReadFile(path)
	var s struct {
		State    string    `json:"state"`
		Unit     string    `json:"unit"`
		Started  time.Time `json:"started_at"`
		Finished time.Time `json:"finished_at"`
	}
	if err != nil || json.Unmarshal(data, &s) != nil || s.Unit != string(marker) {
		return ""
	}
	switch s.State {
	case "running":
		if age := time.Since(s.Started); age >= 0 && age <= restoreResultTTL {
			return s.Unit
		}
		// После долгого обрыва отличаем работающую службу от зависшего JSON.
		active, _, err := restoreUnitProbe(s.Unit, 3*time.Second)
		if err == nil && (active == "active" || active == "activating" || active == "reloading") {
			return s.Unit
		}
	case "done", "error":
		if age := time.Since(s.Finished); age >= 0 && age <= restoreResultTTL {
			return s.Unit
		}
	}
	return ""
}

// restoreStatus — GET /api/restore/status. running/done/error без ложного успеха.
func (s *Server) restoreStatus(w http.ResponseWriter, r *http.Request) {
	status := readRestoreStatus()
	if status == nil {
		httpx.WriteJSON(w, map[string]any{"state": "idle"})
		return
	}
	if message := restoreUnitFailure(status); message != "" && runMu.TryLock() {
		status = finishDeadRestore(status, message)
		runMu.Unlock()
	}
	// Старый done → idle. Не удаляем файл: его уже мог заменить другой job.
	// error остаётся видимым до след.
	// restore (пользователь видит сбой, не теряется).
	if state, _ := status["state"].(string); state == "done" {
		if fin, _ := status["finished_at"].(string); fin != "" {
			if t, err := time.Parse(time.RFC3339, fin); err == nil && time.Since(t) > restoreResultTTL {
				httpx.WriteJSON(w, map[string]any{"state": "idle"})
				return
			}
		}
	}
	httpx.WriteJSON(w, status)
}

// buildRestoreReport — read-only отчёт из preflight-проверенного staging.
func buildRestoreReport(staging string, s *Server, lay restore.Layout) map[string]any {
	report := map[string]any{"archive_domain": "", "created": ""}
	var warnings []string
	var ipv4, ipv6 string
	if data, err := os.ReadFile(filepath.Join(staging, lay.Manifest)); err == nil {
		for _, l := range strings.Split(string(data), "\n") {
			if v, ok := strings.CutPrefix(l, "ipv4: "); ok {
				ipv4 = v
			}
			if v, ok := strings.CutPrefix(l, "ipv6: "); ok {
				ipv6 = v
			}
			if strings.HasPrefix(l, "version:") {
				report["archive_version"] = strings.TrimSpace(strings.TrimPrefix(l, "version:"))
			}
			if strings.HasPrefix(l, "domain:") {
				report["archive_domain"] = strings.TrimSpace(strings.TrimPrefix(l, "domain:"))
			}
			if strings.HasPrefix(l, "created:") {
				report["created"] = strings.TrimSpace(strings.TrimPrefix(l, "created:"))
				report["archive_created"] = report["created"]
			}
		}
	}
	// ValidateStaging гарантирует БД валидна и совместима → has_db=true честно.
	report["has_db"] = true
	archDB := filepath.Join(staging, lay.DB)
	clients, nodes, sshPort, _ := restore.ArchiveStats(archDB)
	report["clients"] = clients
	report["nodes"] = nodes
	// Do not open the uploaded database via store.Open: it runs migrations.
	db, err := sql.Open("sqlite", "file:"+archDB+"?mode=ro&immutable=1")
	if err == nil {
		defer db.Close()
		var admin, secret string
		if db.QueryRow(`SELECT COALESCE((SELECT value FROM settings WHERE key='tg_admin'),''),COALESCE((SELECT value FROM settings WHERE key='secret_path'),'')`).Scan(&admin, &secret) == nil {
			current := s.store.GetSetting("secret_path", "")
			if current != "" && secret != "" {
				report["different_installation"] = secret != current
			}
			if admin != "" && admin != "0" {
				warnings = append(warnings, "Telegram: не запускайте один бот на двух серверах. При смене получателя включите отправку копий заново после проверки адресата.")
			}
		}
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM inbounds WHERE tag != ?`, dispatcherTag).Scan(&n); err == nil {
			report["protocols"] = n
		}
		var raw string
		var ar routing.AlwaysRules
		if err := db.QueryRow(`SELECT COALESCE((SELECT value FROM settings WHERE key='always_rules'),'')`).Scan(&raw); err == nil && (raw == "" || json.Unmarshal([]byte(raw), &ar) == nil) {
			n := len(ar.BlockCategories) + len(ar.BlockDomains) + len(ar.BlockIPs) + len(ar.DirectIPs) + len(ar.ProxyIPs) + len(ar.DirectCategories) + len(ar.ProxyCategories) + len(ar.DirectDomains) + len(ar.ProxyDomains)
			if ar.BlockTorrent {
				n++
			}
			report["rules"] = n
		}
	}
	for _, field := range []string{"protocols", "rules"} {
		if report[field] == nil {
			report[field] = nil
			warnings = append(warnings, "Не удалось прочитать из архивной БД: "+field)
		}
	}
	currentDomain := s.domain
	report["destination_domain"] = currentDomain
	report["address_change"] = compareBackupAddresses(ipv4, ipv6, systemapi.BackupAddresses())
	archiveDomain, _ := report["archive_domain"].(string)
	if archiveDomain != "" && currentDomain != "" {
		report["domain_match"] = archiveDomain == currentDomain
	}
	if sshPort != "" {
		report["archive_ssh_port"] = sshPort
	}
	hasFile := func(path string) bool {
		info, err := os.Stat(filepath.Join(staging, path))
		return err == nil && info.Mode().IsRegular()
	}
	report["has_node_key"] = len(lay.Keys) > 0 && hasFile(lay.Keys[0])
	for _, path := range []string{lay.Xray, lay.Tunnel} {
		if !hasFile(path) {
			warnings = append(warnings, "В архиве отсутствует "+filepath.Base(path))
		}
	}
	camoDir := filepath.Join(staging, lay.CamoDir)
	report["has_camo_custom"] = false
	if entries, err := os.ReadDir(camoDir); err == nil && len(entries) > 0 {
		report["has_camo_custom"] = true
	}
	report["has_xray_config"] = hasFile(lay.Xray)
	if match, ok := report["domain_match"].(bool); ok && !match {
		warnings = append(warnings, "домен в архиве отличается — для старых ссылок нужен прежний домен, иначе выдайте новые ссылки")
	}
	if nodes > 0 {
		warnings = append(warnings, "При смене IP мастера разрешите новый IP на нодах. После переноса проверьте SSH-доступ к каждой ноде.")
	}
	warnings = append(warnings, "TLS из архива не переносится. Проверьте сертификат и DNS текущего сервера.")
	warnings = append(warnings, "пароль и секретный путь текущей панели НЕ меняются; все сессии завершаются")
	warnings = append(warnings, "SSH-порт текущий сохраняется (не из архива)")
	report["warnings"] = warnings
	report["transfers"] = []string{
		"клиенты, ноды, сквады, протоколы, настройки",
		"Xray config (REALITY ключи, outbounds)",
		"tunnel.env (uuid каскада)",
		"node_key + known_hosts (если есть)",
		"camo-custom (если есть)",
	}
	return report
}

func newToken() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// jsonEscape — минимальное экранирование для встраивания сообщения в JSON-строку
// статуса (избегаем fmt на marshal ошибок запуска).
func jsonEscape(s string) string {
	b, _ := json.Marshal(s)
	return strings.Trim(string(b), `"`)
}

// writeStatusFile — единая точка JSON-writing статуса: парсит state/message/unit
// из payload и передаёт restore.FileStatusWriter (она добавляет started_at/
// finished_at и пишет атомарно через util.WriteFileAtomic). Ошибки не глотаются.
func writeStatusFile(payload string) error {
	var doc struct {
		State   string `json:"state"`
		Message string `json:"message"`
		Unit    string `json:"unit"`
	}
	if err := json.Unmarshal([]byte(payload), &doc); err != nil {
		return err
	}
	return (restore.FileStatusWriter{Path: resolvedStatusFilePath(), Unit: doc.Unit}).Write(doc.State, doc.Message)
}

func readRestoreStatus() map[string]any {
	data, err := os.ReadFile(resolvedStatusFilePath())
	var st map[string]any
	if err != nil || json.Unmarshal(data, &st) != nil {
		return nil
	}
	return st
}

// Вызывается под runMu. Чужой результат не снимает защиту текущего запуска.
func previousRestoreFinished() bool {
	status := readRestoreStatus()
	if status["unit"] == launchUnit && status["state"] == "running" && pastGrace(status) {
		if message := restoreUnitFailure(status); message != "" {
			status = finishDeadRestore(status, message)
		}
	}
	terminal := status["state"] == "done" || status["state"] == "error"
	return terminal && status["unit"] == launchUnit && !restore.RestoreLockHeld(restoreDBPath())
}

// restoreUnitRe — валидация durable unit-имени из status-файла (trusted только
// канонический xkit-restore-<цифры>). Защита от injection/произвольных имён в
// systemctl show (команда идёт аргументами, но имя всё равно валидируем).
var restoreUnitRe = regexp.MustCompile(`^xkit-restore-[0-9]+$`)

// restoreUnitGrace — окно после started_at, в течение которого мёртвый/not-found
// unit НЕ выносится в ошибку: systemd-run мог ещё не стартовать процесс (launch
// в процессе). После grace мёртвый unit = job умер без core error-write.
const restoreUnitGrace = 15 * time.Second

// restoreUnitProbe — запрос активного состояния transient unit через systemctl
// show (bounded timeout). Seam: тесты подменяют. Возвращает ActiveState/SubState
// ("active"/"activating"/"failed"/"inactive"/"" для not-found) и ошибку для
// DBus/permission/tool-missing/timeout.
var restoreUnitProbe = func(unit string, timeout time.Duration) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", "show", unit, "--property=ActiveState,SubState", "--value").Output()
	if err != nil {
		return "", "", err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	active, sub := "", ""
	if len(lines) > 0 {
		active = lines[0]
	}
	if len(lines) > 1 {
		sub = lines[1]
	}
	return active, sub, nil
}

// Ошибка опроса или переходное состояние не доказывают завершение службы.
func restoreUnitFailure(status map[string]any) string {
	unit, _ := status["unit"].(string)
	if status["state"] != "running" || !restoreUnitRe.MatchString(unit) {
		return ""
	}
	active, _, err := restoreUnitProbe(unit, 3*time.Second)
	if err != nil {
		return ""
	}
	switch active {
	case "failed":
		return "восстановление завершилось с ошибкой (служба: " + unit + ")"
	case "inactive", "":
		if pastGrace(status) {
			return "восстановление завершилось без отчёта (служба: " + unit + ")"
		}
	}
	return ""
}

// Под runMu перепроверяем снимок и lock: за время systemctl мог смениться job.
func finishDeadRestore(status map[string]any, message string) map[string]any {
	latest := readRestoreStatus()
	if latest == nil || restore.RestoreLockHeld(restoreDBPath()) {
		return status
	}
	if latest["unit"] != status["unit"] || latest["state"] != "running" || latest["started_at"] != status["started_at"] {
		return latest
	}
	unit := status["unit"].(string)
	_ = (restore.FileStatusWriter{Path: resolvedStatusFilePath(), Unit: unit}).Write("error", message)
	return map[string]any{"state": "error", "unit": unit, "message": message}
}

// pastGrace — true если started_at старее restoreUnitGrace (или отсутствует).
func pastGrace(status map[string]any) bool {
	started, _ := status["started_at"].(string)
	if started == "" {
		return true // нет start time → grace не действует
	}
	t, err := time.Parse(time.RFC3339, started)
	if err != nil {
		return true
	}
	return time.Since(t) > restoreUnitGrace
}

// resetRestoreState — сброс token store + concurrent guard (тесты).
func resetRestoreState() {
	pendingMu.Lock()
	for _, p := range pending {
		p.release()
	}
	pending = map[string]pendingArchive{}
	pendingMu.Unlock()
	runMu.Lock()
	running = false
	launchUnit = ""
	runMu.Unlock()
}
func (p pendingArchive) release() {
	if p.unlocked != nil {
		p.unlocked.Close()
	} else {
		os.Remove(p.path)
	}
}
func compareBackupAddresses(v4, v6 string, current systemapi.PublicIPs) string {
	result := "unknown"
	for i, p := range [][2]string{{v4, current.V4.IP}, {v6, current.V6.IP}} {
		a, e := netip.ParseAddr(p[0])
		b, f := netip.ParseAddr(p[1])
		if e != nil || f != nil || a.Is4() != (i == 0) || a.Is4() != b.Is4() {
			continue
		}
		if a != b {
			return "changed"
		}
		result = "match"
	}
	return result
}
