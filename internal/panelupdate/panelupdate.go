package panelupdate

// Авто-откат самообновления панели (задача 1.3.0).
//
// Пакет содержит только механику сторожа: атомарную подмену бинаря, detached-
// процесс, health-проверку, одноразовый маркер и долговечный результат.
// HTTP/Store-слой (настройки из БД, PublishPendingRollback, panelUpdateResult)
// остался в internal/api — он требует *Server.
//
// Поток:
//  1. Хендлер установки (internal/api, panelUpdateInstall) перед подменой бинаря
//     атомарно сохраняет текущий /usr/local/bin/xkit-panel → xkit-panel.prev
//     (BackupBinary: copy→tmp 0600, проверка размера и exec-bit, chmod 0755, rename).
//  2. После install стартует detached watchdog (SpawnWatchdog):
//     отдельный процесс (systemd-run --scope либо setsid+nohup), переживает рестарт
//     панели. Спит N секунд (rollback_timeout_sec, дефолт 20), затем проверяет
//     локальный health и версию бинарника. Если панель не поднялась / версия не та —
//     восстанавливает .prev, рестартит сервис, пишет маркер update-rollback.json
//     И долговечный результат update-result.json.
//  3. При старте панель читает маркер (api.PublishPendingRollback) и публикует его
//     как событие update/error, переносит в долговечный результат, затем удаляет
//     одноразовый маркер. api.panelUpdateResult читает долговечный результат.
//
// Тесты: подменяемые vars (Backup/Restore/RestartService/SpawnWatchdog)
// + CheckPanelHealth против локального httptest-сервера. systemd не требуется.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	PanelBinPath        = "/usr/local/bin/xkit-panel"
	PanelPrevPath       = "/usr/local/bin/xkit-panel.prev"
	PanelRollbackMarker = "/var/lib/xkit-panel/update-rollback.json"
	PanelRollbackResult = "/var/lib/xkit-panel/update-result.json"
	PanelServiceName    = "xkit-panel"
	// panelHealthPath — маршрут health без секрета (RB-01): локальный versioned
	// health для watchdog. Внешние запросы получают decoy через LocalHealthHandler.
	panelHealthPath = "/api/health"
	// PanelHealthURL — fallback (const): watchdog использует s.healthURL если задан.
	PanelHealthURL = "http://127.0.0.1:8080" + panelHealthPath

	SettingAutoRollbackEnabled = "auto_rollback_enabled" // "1" → on (default on), "0"/"off" → off
	SettingRollbackTimeoutSec  = "rollback_timeout_sec"  // default 20, 1..600

	DefaultRollbackTimeoutSec = 20

	// SpawnConfirmTimeout — окно подтверждения запуска watchdog-процесса (RB-03).
	// systemd-run --scope выходит быстро (создал unit); setsid-процесс живёт.
	// Если процесс завершился за это время с ошибкой — spawn провалился.
	SpawnConfirmTimeout = 300 * time.Millisecond

	// PostRestartReadyTimeout — bounded readiness-check после restore+restart (RB-04).
	PostRestartReadyTimeout = 15 * time.Second
)

// RollbackMarker — содержимое /var/lib/xkit-panel/update-rollback.json.
// Watchdog пишет его при откате; панель при старте читает и публикует
// событие update/error, переносит в update-result.json, затем удаляет.
type RollbackMarker struct {
	Timestamp string `json:"timestamp"`
	From      string `json:"from_version"`
	To        string `json:"to_version"`
	Reason    string `json:"reason"`
	Restored  bool   `json:"restored"`
}

// WatchdogOpts — параметры сторожа отката. Передаются как JSON в
// `xkit-panel --rollback-watchdog <json>` (detached-процесс).
type WatchdogOpts struct {
	TimeoutSec  int    `json:"timeout_sec"`
	WantVersion string `json:"want_version"`
	PrevPath    string `json:"prev_path"`
	BinPath     string `json:"bin_path"`
	HealthURL   string `json:"health_url"`
	MarkerPath  string `json:"marker_path"`
	ResultPath  string `json:"result_path"`
	ServiceName string `json:"service_name"`
}

// UpdateResult — долговечный итог последней попытки обновления (RB-06).
// Переживает публикацию события и рестарт панели.
type UpdateResult struct {
	Status          string `json:"status"`           // rolled_back | failed | applied | idle
	Version         string `json:"version"`          // текущая версия панели (на момент записи)
	TargetVersion   string `json:"target_version"`   // целевая версия обновления
	PreviousVersion string `json:"previous_version"` // предыдущая версия (источник .prev)
	RollbackReason  string `json:"rollback_reason,omitempty"`
	RollbackAt      string `json:"rollback_at,omitempty"`
	Restored        bool   `json:"restored"`
	Error           string `json:"error,omitempty"`
}

// PanelHealthPath возвращает путь локального health-эндпоинта для watchdog.
// Экспортируется для main.go (вычисление URL из --listen).
func PanelHealthPath() string { return panelHealthPath }


// --- backup / restore ---

// BackupBinary атомарно копирует текущий бинарь в .prev:
// tmp-файл 0600 → проверка размера и exec-bit исходника → chmod 0755 → rename.
// Требования задачи: 0600 при создании, 0755 финал, проверка размера/exec-bit.
func BackupBinary(srcPath, prevPath string) error {
	srcInfo, err := os.Stat(srcPath)
	if err != nil {
		return fmt.Errorf("backup: текущий бинарь %s недоступен: %w", srcPath, err)
	}
	if srcInfo.Mode()&0o111 == 0 {
		return fmt.Errorf("backup: текущий бинарь %s не исполняемый (mode=%s)", srcPath, srcInfo.Mode())
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	tmp := prevPath + ".tmp"
	dst, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		os.Remove(tmp)
		return err
	}
	if err := dst.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	tmpInfo, err := os.Stat(tmp)
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if tmpInfo.Size() != srcInfo.Size() {
		os.Remove(tmp)
		return fmt.Errorf("backup: размер не совпал (src=%d dst=%d)", srcInfo.Size(), tmpInfo.Size())
	}
	// .prev — исполняемый 0755: watchdog/restore подменяет им рабочий бинарь.
	if err := os.Chmod(tmp, 0o755); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, prevPath); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// RestoreBinary подменяет рабочий бинарь сохранённым .prev (install -m755).
func RestoreBinary(prevPath, binPath string) error {
	if _, err := os.Stat(prevPath); err != nil {
		return fmt.Errorf("restore: backup %s недоступен: %w", prevPath, err)
	}
	out, err := exec.Command("install", "-m755", prevPath, binPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("restore: %v: %s", err, out)
	}
	return nil
}

// --- подменяемые точки (тесты заменяют своими реализациями) ---

var Backup = BackupBinary
var Restore = RestoreBinary

// RestartService рестартит сервис и ВОЗВРАЩАЕТ ошибку (RB-04).
// Прежняя реализация отбрасывала ошибку systemctl — неработающий сервис
// объявлялся восстановленным.
var RestartService = func(name string) error {
	return exec.Command("systemctl", "restart", name).Run()
}
var SpawnWatchdog = SpawnRollbackWatchdog

// --- health-проверка ---

// CheckPanelHealth делает GET health-url и проверяет panel=="ok" + версию.
// Используется watchdog-процессом; в тестах указываем локальный httptest-URL.
func CheckPanelHealth(url, wantVersion string, timeout time.Duration) error {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(url)
	if err != nil {
		return fmt.Errorf("health: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health: HTTP %d", resp.StatusCode)
	}
	var h struct {
		Panel   string `json:"panel"`
		Version string `json:"version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		return fmt.Errorf("health: decode: %w", err)
	}
	if h.Panel != "ok" {
		return fmt.Errorf("health: panel=%q (не ok)", h.Panel)
	}
	if wantVersion != "" {
		want := strings.TrimPrefix(wantVersion, "v")
		got := strings.TrimPrefix(h.Version, "v")
		if got != want {
			return fmt.Errorf("health: версия %q ≠ ожидаемой %q", h.Version, wantVersion)
		}
	}
	return nil
}

// RunRollbackWatchdog — точка входа detached-сторожа (вызывается из
// `xkit-panel --rollback-watchdog <json>`). В тестах вызывается напрямую с
// подменёнными Restore/RestartService и локальным health-URL.
// Возвращает exit-код для main.
//
// RB-04: exit 0 только при фактически подтверждённом успехе (restore + restart
// OK + post-restart readiness). RB-05: маркер пишется ДО restart. RB-06:
// долговечный результат пишется отдельно от одноразового маркера.
func RunRollbackWatchdog(opts WatchdogOpts) int {
	if opts.TimeoutSec <= 0 {
		opts.TimeoutSec = DefaultRollbackTimeoutSec
	}
	if opts.MarkerPath == "" {
		opts.MarkerPath = PanelRollbackMarker
	}
	if opts.ResultPath == "" {
		opts.ResultPath = PanelRollbackResult
	}
	if opts.PrevPath == "" {
		opts.PrevPath = PanelPrevPath
	}
	if opts.BinPath == "" {
		opts.BinPath = PanelBinPath
	}
	if opts.HealthURL == "" {
		opts.HealthURL = PanelHealthURL
	}
	if opts.ServiceName == "" {
		opts.ServiceName = PanelServiceName
	}
	time.Sleep(time.Duration(opts.TimeoutSec) * time.Second)

	if err := CheckPanelHealth(opts.HealthURL, opts.WantVersion, 5*time.Second); err == nil {
		// панель поднялась нужной версией — отката нет.
		// RB-06: запишем успешный результат (applied) в долговечный файл.
		_ = WriteUpdateResult(opts.ResultPath, UpdateResult{
			Status:        "applied",
			TargetVersion: opts.WantVersion,
		})
		return 0
	}
	// панель не поднялась / версия не та → откат на .prev.
	marker := RollbackMarker{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		To:        opts.WantVersion,
		Reason:    "панель не поднялась после обновления (health/version mismatch)",
	}
	// RB-05: пишем маркер ДО restart — стартующий процесс не должен пропустить
	// событие из-за поздней записи. Ошибку записи не игнорируем.
	if err := WriteRollbackMarker(opts.MarkerPath, marker); err != nil {
		// маркер не записался — всё равно продолжаем restore, но отмечаем в reason.
		marker.Reason = "откат выполняется, но запись маркера не удалась: " + err.Error() + " (исходная причина: " + marker.Reason + ")"
	}

	if err := Restore(opts.PrevPath, opts.BinPath); err != nil {
		// restore не удался — обновляем маркер с причиной ошибки.
		marker.Restored = false
		marker.Reason = "откат не удался: " + err.Error()
		_ = WriteRollbackMarker(opts.MarkerPath, marker)
		// RB-06: долговечный результат — failed (restore не завершён).
		_ = WriteUpdateResult(opts.ResultPath, UpdateResult{
			Status:         "failed",
			TargetVersion:  opts.WantVersion,
			RollbackReason: marker.Reason,
			RollbackAt:     marker.Timestamp,
			Restored:       false,
		})
		return 1
	}
	marker.Restored = true

	// RB-04: обрабатываем ошибку restart — неработающий сервис не успех.
	if err := RestartService(opts.ServiceName); err != nil {
		marker.Reason = "restore завершён, но restart сервиса не удался: " + err.Error()
		_ = WriteRollbackMarker(opts.MarkerPath, marker)
		_ = WriteUpdateResult(opts.ResultPath, UpdateResult{
			Status:         "failed",
			TargetVersion:  opts.WantVersion,
			RollbackReason: marker.Reason,
			RollbackAt:     marker.Timestamp,
			Restored:       true, // restore OK, но сервис не поднялся
		})
		return 1
	}

	// RB-04: bounded readiness-check после restart — подтверждаем, что
	// восстановленная панель реально поднялась.
	if err := CheckPanelHealth(opts.HealthURL, opts.WantVersion, PostRestartReadyTimeout); err != nil {
		// Health не подтвердился, но restore+restart выполнены — это не полный
		// успех. Отмечаем в маркере и результате, возвращаем ошибку.
		marker.Reason = "restore + restart выполнены, но панель не подтвердила health: " + err.Error()
		_ = WriteRollbackMarker(opts.MarkerPath, marker)
		_ = WriteUpdateResult(opts.ResultPath, UpdateResult{
			Status:         "failed",
			TargetVersion:  opts.WantVersion,
			RollbackReason: marker.Reason,
			RollbackAt:     marker.Timestamp,
			Restored:       true,
		})
		return 1
	}

	// Полный успех: restore + restart + readiness подтверждены.
	_ = WriteRollbackMarker(opts.MarkerPath, marker)
	_ = WriteUpdateResult(opts.ResultPath, UpdateResult{
		Status:         "rolled_back",
		TargetVersion:  opts.WantVersion,
		RollbackReason: marker.Reason,
		RollbackAt:     marker.Timestamp,
		Restored:       true,
	})
	return 0
}

// RunRollbackWatchdogFromJSON — обёртка для cmd/panel/main.go: парсит JSON-args.
func RunRollbackWatchdogFromJSON(jsonArg string) int {
	var opts WatchdogOpts
	if err := json.Unmarshal([]byte(jsonArg), &opts); err != nil {
		return 2
	}
	return RunRollbackWatchdog(opts)
}

// SpawnRollbackWatchdog запускает detached-процесс сторожа и подтверждает
// его жизнеспособность (RB-03). Предпочитает systemd-run --scope (журнал,
// отвязка от панели); при отсутствии systemd — setsid+nohup.
//
// RB-03: c.Start() возвращает nil даже если процесс немедленно упал (например,
// systemd-run exit 23). Мы ожидаем краткое окно и проверяем, что процесс не
// завершился с ошибкой. Для systemd-run --scope быстрый exit 0 — нормально
// (unit создан); для setsid быстрый exit — сломанный бинарь.
func SpawnRollbackWatchdog(opts WatchdogOpts) error {
	args, err := json.Marshal(opts)
	if err != nil {
		return err
	}

	var usingSystemdRun bool
	var c *exec.Cmd
	if path, err := exec.LookPath("systemd-run"); err == nil {
		usingSystemdRun = true
		c = exec.Command(path, "--scope", "--unit=xkit-panel-rollback-watchdog",
			PanelBinPath, "--rollback-watchdog", string(args))
	} else {
		c = exec.Command(PanelBinPath, "--rollback-watchdog", string(args))
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	c.Stdin, c.Stdout, c.Stderr = nil, nil, nil

	if err := c.Start(); err != nil {
		return fmt.Errorf("watchdog start: %w", err)
	}

	// RB-03: подтверждаем, что процесс не упал немедленно.
	waitCh := make(chan error, 1)
	go func() { waitCh <- c.Wait() }()
	select {
	case werr := <-waitCh:
		if werr != nil {
			return fmt.Errorf("watchdog процесс завершился с ошибкой при запуске: %w", werr)
		}
		// systemd-run --scope выходит 0 после создания unit — это успех.
		// setsid-процесс, завершившийся 0 немедленно — подозрительно (broken binary
		// или флаг не обработан), но не обязательно ошибка. Для setsid требуем,
		// чтобы процесс прожил дольше окна подтверждения.
		if !usingSystemdRun {
			return fmt.Errorf("watchdog завершился немедленно (сломанный бинарь или флаг не обработан)")
		}
		return nil
	case <-time.After(SpawnConfirmTimeout):
		// Процесс ещё работает — watchdog запущен и жив.
		return nil
	}
}

// --- маркер и долговечный результат ---

func WriteRollbackMarker(path string, m RollbackMarker) error {
	if dir := filepath.Dir(path); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadRollbackMarker читает файл-маркер. Возвращает (nil, err) если файла нет.
func ReadRollbackMarker(path string) (*RollbackMarker, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m RollbackMarker
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// WriteUpdateResult записывает долговечный результат обновления (RB-06).
func WriteUpdateResult(path string, r UpdateResult) error {
	if dir := filepath.Dir(path); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadUpdateResult читает долговечный результат. Возвращает (nil, err) если файла нет.
func ReadUpdateResult(path string) (*UpdateResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r UpdateResult
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	return &r, nil
}




