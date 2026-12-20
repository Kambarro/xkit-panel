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
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/restore"
	"github.com/kambarro/xkit-panel/internal/routing"
)

const restoreMaxSize = 128 << 20 // 128 МБ сжатого

// ---- token store + concurrent guard ----
// analyze складирует preflight-проверенный архив и выдаёт opaque token; apply
// принимает ТОЛЬКО token (не произвольный путь) и сверяет hash staged-файла.
type pendingArchive struct {
	path    string
	hash    string
	created time.Time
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
	r.Body = http.MaxBytesReader(w, r.Body, restoreMaxSize)
	if err := r.ParseMultipartForm(restoreMaxSize); err != nil {
		http.Error(w, "архив слишком большой (лимит 128 МБ)", 413)
		return
	}
	file, header, err := r.FormFile("archive")
	if err != nil {
		http.Error(w, "файл не загружен (поле archive)", 400)
		return
	}
	defer file.Close()
	tmpArchive, err := os.CreateTemp("", "xkit-restore-upload-*.tar.gz")
	if err != nil {
		http.Error(w, "tmp: "+err.Error(), 500)
		return
	}
	if _, err := io.Copy(tmpArchive, file); err != nil {
		tmpArchive.Close()
		os.Remove(tmpArchive.Name())
		http.Error(w, "чтение архива: "+err.Error(), 500)
		return
	}
	tmpArchive.Close()
	defer os.Remove(tmpArchive.Name())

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
	if err := restore.PreflightExtract(tmpArchive.Name(), staging, lay); err != nil {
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

	// stage: persistent copy + opaque token + hash binding (apply примет только это).
	data, err := os.ReadFile(tmpArchive.Name())
	if err != nil {
		http.Error(w, "read archive: "+err.Error(), 500)
		return
	}
	sum := sha256.Sum256(data)
	token := newToken()
	stagedPath := filepath.Join(os.TempDir(), "xkit-restore-staged-"+token+".tar.gz")
	if err := os.WriteFile(stagedPath, data, 0600); err != nil {
		http.Error(w, "stage: "+err.Error(), 500)
		return
	}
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
			os.Remove(pending[oldestTok].path)
			delete(pending, oldestTok)
		}
	}
	pending[token] = pendingArchive{path: stagedPath, hash: hex.EncodeToString(sum[:]), created: time.Now()}
	// cleanup expired staged archives (deferred GC).
	for t, p := range pending {
		if time.Since(p.created) > tokenTTL {
			os.Remove(p.path)
			delete(pending, t)
		}
	}
	pendingMu.Unlock()

	// wire key archive_path сохранён (UI не меняется), но значение — opaque token,
	// не filesystem path: apply не принимает произвольный путь.
	report["archive_path"] = token
	report["archive_name"] = header.Filename
	httpx.WriteJSON(w, report)
}

// restoreApply — POST /api/restore/apply {archive_path: token}.
// Token → staged+проверенный архив; hash binding; concurrent guard; запуск через
// systemd-run (своя cgroup). Успех запуска проверяется ДО HTTP ok.
func (s *Server) restoreApply(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ArchivePath string `json:"archive_path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ArchivePath == "" {
		http.Error(w, "archive_path обязателен", 400)
		return
	}
	// resolve opaque token → staged verified archive (expired/reused → reject).
	pendingMu.Lock()
	pa, ok := pending[body.ArchivePath]
	if !ok || time.Since(pa.created) > tokenTTL {
		if ok {
			os.Remove(pa.path)
			delete(pending, body.ArchivePath)
		}
		pendingMu.Unlock()
		http.Error(w, "токен истёк или неизвестен — загрузите архив заново", 410)
		return
	}
	pendingMu.Unlock()
	// hash binding: staged файл не подменён.
	data, err := os.ReadFile(pa.path)
	if err != nil {
		http.Error(w, "staged архив не найден — загрузите заново", 410)
		return
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != pa.hash {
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
	// concurrent guard: если running, но status говорит done/error — предыдущий
	// job закончился (панель выжила при сбое до stop) → снимаем stale running,
	// retry разрешён. Иначе второй apply пока идёт — 409.
	runMu.Lock()
	if running {
		switch readStatusState() {
		case "done", "error":
			running = false // stale: job завершился, панель жива — разрешаем retry
		}
	}
	if running {
		runMu.Unlock()
		http.Error(w, "восстановление уже запущено", 409)
		return
	}
	running = true
	runMu.Unlock()
	// unit — уникальный durable идентификатор job: пишется в status JSON при
	// каждом write (running и error-on-launch-failure) и передаётся launcher
	// через launchUnit (--setenv=XKIT_RESTORE_UNIT). CLI job читает env и пишет
	// тот же unit. Сигнатура launcher сохранена (1-arg seam).
	unit := newRestoreUnit()
	launchUnit = unit
	// running-статус до запуска (UI видит running сразу). Ошибка записи статуса →
	// 5xx без запуска (нельзя запустить restore, не имея возможности сообщить ход).
	if err := writeStatusFile(`{"state":"running","unit":"` + unit + `"}`); err != nil {
		runMu.Lock()
		running = false
		runMu.Unlock()
		http.Error(w, "status write: "+err.Error(), 500)
		return
	}
	// launch via systemd-run (transient unit, own cgroup — R01).
	if err := restoreJobLauncher(pa.path); err != nil {
		runMu.Lock()
		running = false
		runMu.Unlock()
		writeStatusFile(`{"state":"error","unit":"` + unit + `","message":"запуск не удался: ` + jsonEscape(err.Error()) + `"}`)
		http.Error(w, "запуск restore не удался: "+err.Error(), 500)
		return
	}
	// token одноразовый: после успешного launch — consume (повторное использование → 410).
	pendingMu.Lock()
	delete(pending, body.ArchivePath)
	pendingMu.Unlock()
	// running сбросится когда панель перезапустится (процесс умирает); status file
	// покажет done/error после завершения transient job. При job-failure без stop
	// status=error снимет stale running при следующем apply.
	httpx.WriteJSON(w, map[string]any{"ok": true, "message": "восстановление запущено, панель перезапустится"})
}

// restoreStatus — GET /api/restore/status. running/done/error без ложного успеха.
func (s *Server) restoreStatus(w http.ResponseWriter, r *http.Request) {
	path := resolvedStatusFilePath()
	data, err := os.ReadFile(path)
	if err != nil {
		httpx.WriteJSON(w, map[string]any{"state": "idle"})
		return
	}
	var status map[string]any
	if err := json.Unmarshal(data, &status); err != nil {
		httpx.WriteJSON(w, map[string]any{"state": "idle"})
		return
	}
	// done > 5мин назад → idle (stale cleanup). error остаётся видимым до след.
	// restore (пользователь видит сбой, не теряется).
	if state, _ := status["state"].(string); state == "done" {
		if fin, _ := status["finished_at"].(string); fin != "" {
			if t, err := time.Parse(time.RFC3339, fin); err == nil && time.Since(t) > 5*time.Minute {
				os.Remove(path)
				httpx.WriteJSON(w, map[string]any{"state": "idle"})
				return
			}
		}
	}
	// running с unit: наблюдаем реальное состояние transient unit (Cycle C).
	// Без unit (старый формат) — просто отдаём status из файла.
	if state, _ := status["state"].(string); state == "running" {
		if unit, _ := status["unit"].(string); unit != "" && restoreUnitRe.MatchString(unit) {
			if observeUnit(status, unit, path, w) {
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
	if data, err := os.ReadFile(filepath.Join(staging, lay.Manifest)); err == nil {
		for _, l := range strings.Split(string(data), "\n") {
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
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM inbounds WHERE tag != ?`, dispatcherTag).Scan(&n); err == nil {
			report["protocols"] = n
		}
		var raw string
		var ar routing.AlwaysRules
		if err := db.QueryRow(`SELECT COALESCE((SELECT value FROM settings WHERE key='always_rules'),'')`).Scan(&raw); err == nil && (raw == "" || json.Unmarshal([]byte(raw), &ar) == nil) {
			n := len(ar.BlockDomains) + len(ar.BlockIPs) + len(ar.DirectIPs) + len(ar.ProxyIPs) + len(ar.DirectCategories) + len(ar.ProxyCategories) + len(ar.DirectDomains) + len(ar.ProxyDomains)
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
		warnings = append(warnings, "домен в архиве не совпадает с текущим — старые ссылки подписок перестанут работать")
	}
	if nodes > 0 {
		warnings = append(warnings, "При смене IP мастера разрешите новый IP на нодах. После переноса проверьте SSH-доступ к каждой ноде.")
	}
	warnings = append(warnings, "TLS из архива не используется — сертификат выпущен заново")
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

// readStatusState — state из restore-status.json ("" если нет/не читается).
func readStatusState() string {
	data, err := os.ReadFile(resolvedStatusFilePath())
	if err != nil {
		return ""
	}
	var st map[string]any
	if err := json.Unmarshal(data, &st); err != nil {
		return ""
	}
	s, _ := st["state"].(string)
	return s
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

// observeUnit — наблюдение transient unit для restoreStatus. Запрашивает реальное
// состояние через restoreUnitProbe; failed → terminal error (persist), dead/
// not-found past grace → terminal error (job умер без отчёта), в пределах grace
// или active/activating → running (не выносим не-стартовавший unit в ошибку).
// probe error → доверяем файлу (running). Никогда не пишет ложный done.
// Возвращает true если ответ уже записан в w (terminal error).
func observeUnit(status map[string]any, unit, path string, w http.ResponseWriter) bool {
	active, _, perr := restoreUnitProbe(unit, 3*time.Second)
	if perr != nil {
		return false // DBus/timeout → доверяем файлу (running)
	}
	switch active {
	case "active", "activating", "reloading":
		return false // действительно running
	case "failed":
		writeTerminalError(path, unit, "восстановление завершилось с ошибкой (служба: "+unit+")")
		httpx.WriteJSON(w, map[string]any{"state": "error", "unit": unit, "message": "восстановление завершилось с ошибкой (служба: " + unit + ")"})
		return true
	case "inactive", "deactivating", "":
		if pastGrace(status) {
			writeTerminalError(path, unit, "восстановление завершилось без отчёта (служба: "+unit+")")
			httpx.WriteJSON(w, map[string]any{"state": "error", "unit": unit, "message": "восстановление завершилось без отчёта (служба: " + unit + ")"})
			return true
		}
		return false // в пределах grace — launch ещё в процессе, не ошибка
	}
	return false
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

// writeTerminalError — persist честного error в status-файл (сходимость: следующий
// poll увидит error, а не вечный running). Ошибки записи не блокируют ответ.
func writeTerminalError(path, unit, msg string) {
	_ = writeStatusFile(`{"state":"error","unit":"` + unit + `","message":"` + jsonEscape(msg) + `"}`)
}

// resetRestoreState — сброс token store + concurrent guard (тесты).
func resetRestoreState() {
	pendingMu.Lock()
	for _, p := range pending {
		os.Remove(p.path)
	}
	pending = map[string]pendingArchive{}
	pendingMu.Unlock()
	runMu.Lock()
	running = false
	launchUnit = ""
	runMu.Unlock()
}
