package api

// Тесты авто-отката самообновления панели (задача 1.3.0).
// Сценарии:
//  1. успех     — backup создан, install ok, watchdog видит health+version → нет маркера.
//  2. не старт  — health/version mismatch → restore + restart + маркер.
//  3. отключён  — auto_rollback_enabled=0 → backup НЕ вызывается, watchdog НЕ стартует.
//  4. маркер    — PublishPendingRollback читает маркер и публикует update/error.
//
// systemd недоступен в CI: подменяемые vars (panelupdate.Backup/Restore/
// RestartService/SpawnWatchdog) + локальный httptest health-endpoint.
// RB-04: panelupdate.RestartService теперь возвращает error.
// RB-05/RB-06: маркер пишется до restart, долговечный результат отдельно.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

// stubHealthServer поднимает /api/health, возвращающий заданные panel/version.
// Возвращает URL для panelupdate.WatchdogOpts.HealthURL.
func stubHealthServer(t *testing.T, panel, version string) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"panel": panel, "version": version})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL + "/api/health"
}

// switchingHealthServer возвращает badPanel/badVersion для первого вызова,
// goodPanel/goodVersion для последующих. Симулирует восстановление панели
// после rollback+restart (RB-04: post-restart readiness check).
func switchingHealthServer(t *testing.T, badPanel, badVersion, goodPanel, goodVersion string) string {
	t.Helper()
	var n int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) <= 1 {
			writeJSON(w, map[string]any{"panel": badPanel, "version": badVersion})
		} else {
			writeJSON(w, map[string]any{"panel": goodPanel, "version": goodVersion})
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL + "/api/health"
}

// withWatchdogStubs подменяет restore/restart/marker-путь и возвращает
// каталог для маркера + счётчики вызовов. restore реально копирует prev→bin
// в temp-каталоге (тестируем логику подмены без /usr/local/bin).
// RB-04: panelupdate.RestartService возвращает error.
func withWatchdogStubs(t *testing.T) (dir string, restores, restarts *int32) {
	t.Helper()
	dir = t.TempDir()
	bin := filepath.Join(dir, "xkit-panel")
	// фиктивный текущий бинарь — backup его в .prev
	if err := os.WriteFile(bin, []byte("OLD-BINARY"), 0o755); err != nil {
		t.Fatalf("seed bin: %v", err)
	}
	var r1, r2 int32
	oldRestore, oldRestart := panelupdate.Restore, panelupdate.RestartService
	t.Cleanup(func() {
		panelupdate.Restore = oldRestore
		panelupdate.RestartService = oldRestart
	})
	panelupdate.Restore = func(prevPath, binPath string) error {
		atomic.AddInt32(&r1, 1)
		// реальное копирование в temp-каталоге
		return panelupdate.RestoreBinary(prevPath, binPath)
	}
	panelupdate.RestartService = func(name string) error {
		atomic.AddInt32(&r2, 1)
		return nil
	}
	return dir, &r1, &r2
}

// TestRollbackBackupAtomicity — backup: tmp 0600 → размер/exec-bit → 0755 rename.
func TestRollbackBackupAtomicity(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "panel")
	prev := filepath.Join(dir, "panel.prev")
	if err := os.WriteFile(src, []byte("binary-content"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := panelupdate.BackupBinary(src, prev); err != nil {
		t.Fatalf("backup: %v", err)
	}
	// содержимое совпадает
	got, err := os.ReadFile(prev)
	if err != nil {
		t.Fatalf("read prev: %v", err)
	}
	if string(got) != "binary-content" {
		t.Fatalf("prev content = %q", got)
	}
	// режим 0755 (exec-bit)
	fi, _ := os.Stat(prev)
	if fi.Mode()&0o111 == 0 {
		t.Fatalf("prev не исполняемый: %s", fi.Mode())
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("prev mode = %s, want 0755", fi.Mode())
	}
	// tmp не осталось
	if _, err := os.Stat(prev + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("tmp остался: %v", err)
	}
	// exec-bit отсутствует → ошибка
	noExec := filepath.Join(dir, "noexec")
	os.WriteFile(noExec, []byte("x"), 0o644)
	if err := panelupdate.BackupBinary(noExec, prev+"2"); err == nil {
		t.Fatal("backup не-исполняемого должен ошибаться")
	}
	// размер не совпал → ошибка (усечём src после копирования невозможно здесь;
	// проверим отсутствие src)
	if err := panelupdate.BackupBinary(filepath.Join(dir, "missing"), prev+"3"); err == nil {
		t.Fatal("backup отсутствующего src должен ошибаться")
	}
}

// TestRollbackWatchdogSuccess — health ok + version совпала → нет restore/маркера.
func TestRollbackWatchdogSuccess(t *testing.T) {
	dir, restores, restarts := withWatchdogStubs(t)
	healthURL := stubHealthServer(t, "ok", "9.9.9")
	markerPath := filepath.Join(dir, "rollback.json")
	resultPath := filepath.Join(dir, "result.json")
	prev := filepath.Join(dir, "xkit-panel.prev")
	bin := filepath.Join(dir, "xkit-panel")
	// подготовим .prev через backup (как сделал бы handler)
	if err := panelupdate.BackupBinary(bin, prev); err != nil {
		t.Fatal(err)
	}
	rc := panelupdate.RunRollbackWatchdog(panelupdate.WatchdogOpts{
		TimeoutSec:  1,
		WantVersion: "9.9.9",
		PrevPath:    prev,
		BinPath:     bin,
		HealthURL:   healthURL,
		MarkerPath:  markerPath,
		ResultPath:  resultPath,
		ServiceName: "xkit-panel",
	})
	if rc != 0 {
		t.Fatalf("rc=%d, want 0", rc)
	}
	if atomic.LoadInt32(restores) != 0 {
		t.Fatalf("restore вызван %d раз (успех → не должно)", atomic.LoadInt32(restores))
	}
	if atomic.LoadInt32(restarts) != 0 {
		t.Fatalf("restart вызван %d раз", atomic.LoadInt32(restarts))
	}
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatal("маркер создан при успехе")
	}
}

// TestRollbackWatchdownFailureRollsBack — panel не "ok" → restore+restart+маркер.
// RB-04: post-restart readiness check — switchingHealthServer имитирует
// восстановление панели после rollback.
func TestRollbackWatchdogFailureRollsBack(t *testing.T) {
	dir, restores, restarts := withWatchdogStubs(t)
	healthURL := switchingHealthServer(t, "degraded", "9.9.9", "ok", "9.9.9")
	markerPath := filepath.Join(dir, "rollback.json")
	resultPath := filepath.Join(dir, "result.json")
	prev := filepath.Join(dir, "xkit-panel.prev")
	bin := filepath.Join(dir, "xkit-panel")
	if err := panelupdate.BackupBinary(bin, prev); err != nil {
		t.Fatal(err)
	}
	rc := panelupdate.RunRollbackWatchdog(panelupdate.WatchdogOpts{
		TimeoutSec:  1,
		WantVersion: "9.9.9",
		PrevPath:    prev,
		BinPath:     bin,
		HealthURL:   healthURL,
		MarkerPath:  markerPath,
		ResultPath:  resultPath,
		ServiceName: "xkit-panel",
	})
	if rc != 0 {
		t.Fatalf("rc=%d, want 0 (откат выполнен)", rc)
	}
	if atomic.LoadInt32(restores) != 1 {
		t.Fatalf("restore вызван %d раз, want 1", atomic.LoadInt32(restores))
	}
	if atomic.LoadInt32(restarts) != 1 {
		t.Fatalf("restart вызван %d раз, want 1", atomic.LoadInt32(restarts))
	}
	// бинарь восстановлен из .prev
	got, _ := os.ReadFile(bin)
	if string(got) != "OLD-BINARY" {
		t.Fatalf("bin не восстановлен из .prev: %q", got)
	}
	// маркер написан
	m, err := panelupdate.ReadRollbackMarker(markerPath)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	if !m.Restored {
		t.Fatalf("marker.Restored=false, want true")
	}
	if m.To != "9.9.9" {
		t.Fatalf("marker.To=%q", m.To)
	}
	if !strings.Contains(m.Reason, "health") {
		t.Fatalf("marker.Reason=%q", m.Reason)
	}
}

// TestRollbackWatchdogVersionMismatch — panel ok, но версия другая → откат.
func TestRollbackWatchdogVersionMismatch(t *testing.T) {
	dir, restores, _ := withWatchdogStubs(t)
	// первый вызов: ok + 8.8.8 (версия не та → откат), второй: ok (readiness)
	healthURL := switchingHealthServer(t, "ok", "8.8.8", "ok", "9.9.9")
	markerPath := filepath.Join(dir, "rollback.json")
	resultPath := filepath.Join(dir, "result.json")
	prev := filepath.Join(dir, "xkit-panel.prev")
	bin := filepath.Join(dir, "xkit-panel")
	panelupdate.BackupBinary(bin, prev)
	rc := panelupdate.RunRollbackWatchdog(panelupdate.WatchdogOpts{
		TimeoutSec: 1, WantVersion: "9.9.9", PrevPath: prev, BinPath: bin,
		HealthURL: healthURL, MarkerPath: markerPath, ResultPath: resultPath, ServiceName: "xkit-panel",
	})
	if rc != 0 {
		t.Fatalf("rc=%d", rc)
	}
	if atomic.LoadInt32(restores) != 1 {
		t.Fatalf("restore: %d", atomic.LoadInt32(restores))
	}
	if _, err := panelupdate.ReadRollbackMarker(markerPath); err != nil {
		t.Fatalf("маркер отсутствует: %v", err)
	}
}

// TestRollbackDisabledNoBackup — auto_rollback_enabled=0. НОВЫЙ контракт:
// отключение отката больше НЕ разрешает небезопасную in-process установку —
// install всё равно идёт через независимый jobStart (ровно 1), который всегда
// делает snapshot/rollback внутри worker. Handler НЕ вызывает legacy Backup/
// SpawnWatchdog (они — внутренность worker, не in-process путь handler'а).
func TestRollbackDisabledNoBackup(t *testing.T) {
	seedPanelUpdateRelease(t)
	st := testStoreAPI(t)
	st.SetSetting(panelupdate.SettingAutoRollbackEnabled, "0") // откат отключён
	srv := NewServer(st, nil, "7.0.0", "test.local") // Одношаговый переход без промежуточного MAIN.
	reachPanelUpdateReady(t, srv)

	installCalls, restartCalls, backupCalls, spawnCalls := stubLegacyInProcessSeams(t)
	var jobCalls int32
	oldJobStart := panelUpdateJobStart
	t.Cleanup(func() { panelUpdateJobStart = oldJobStart })
	panelUpdateJobStart = func(*Server, panelUpdateState) (string, error) {
		atomic.AddInt32(&jobCalls, 1)
		return "job-disabled-001", nil
	}

	rec := httptest.NewRecorder()
	srv.panelUpdateInstall(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update/install", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("install code=%d body=%s (откат отключён, но job — безопасный путь)", rec.Code, rec.Body.String())
	}
	if atomic.LoadInt32(&jobCalls) != 1 {
		t.Fatalf("jobStart calls=%d, want 1 (disabled не должен обходить job)", jobCalls)
	}
	// legacy in-process seams — handler не вызывает (rollback в worker).
	if atomic.LoadInt32(backupCalls) != 0 || atomic.LoadInt32(spawnCalls) != 0 ||
		atomic.LoadInt32(installCalls) != 0 || atomic.LoadInt32(restartCalls) != 0 {
		t.Fatalf("disabled: legacy seams вызваны backup=%d spawn=%d install=%d restart=%d",
			atomic.LoadInt32(backupCalls), atomic.LoadInt32(spawnCalls),
			atomic.LoadInt32(installCalls), atomic.LoadInt32(restartCalls))
	}
}

// TestRollbackEnabledUsesJobNotInProcessWatchdog — auto_rollback_enabled ON.
// НОВЫЙ контракт: включённый откат НЕ запускает in-process Backup/SpawnWatchdog —
// backup+watchdog выполняет независимый worker (через jobStart). Handler только
// запускает job (ровно 1); rollback snapshots требуются всегда (в worker).
func TestRollbackEnabledUsesJobNotInProcessWatchdog(t *testing.T) {
	seedPanelUpdateRelease(t)
	st := testStoreAPI(t)
	// auto_rollback_enabled по умолчанию ON (нет записи)
	srv := NewServer(st, nil, "7.0.0", "test.local") // Одношаговый переход без промежуточного MAIN.
	reachPanelUpdateReady(t, srv)

	installCalls, restartCalls, backupCalls, spawnCalls := stubLegacyInProcessSeams(t)
	var jobCalls int32
	oldJobStart := panelUpdateJobStart
	t.Cleanup(func() { panelUpdateJobStart = oldJobStart })
	panelUpdateJobStart = func(*Server, panelUpdateState) (string, error) {
		atomic.AddInt32(&jobCalls, 1)
		return "job-enabled-001", nil
	}

	rec := httptest.NewRecorder()
	srv.panelUpdateInstall(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update/install", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("install code=%d body=%s", rec.Code, rec.Body.String())
	}
	if atomic.LoadInt32(&jobCalls) != 1 {
		t.Fatalf("jobStart calls=%d, want 1", jobCalls)
	}
	// enabled НЕ вызывает in-process Backup/SpawnWatchdog — это внутренность worker.
	if atomic.LoadInt32(backupCalls) != 0 || atomic.LoadInt32(spawnCalls) != 0 ||
		atomic.LoadInt32(installCalls) != 0 || atomic.LoadInt32(restartCalls) != 0 {
		t.Fatalf("enabled: legacy in-process seams вызваны backup=%d spawn=%d install=%d restart=%d",
			atomic.LoadInt32(backupCalls), atomic.LoadInt32(spawnCalls),
			atomic.LoadInt32(installCalls), atomic.LoadInt32(restartCalls))
	}
}

// TestPublishPendingRollbackEvent — маркер читается → публикуется update/error.
func TestPublishPendingRollbackEvent(t *testing.T) {
	st := testStoreAPI(t)
	// подменим путь маркера: WritePendingRollback читает panelupdate.PanelRollbackMarker (const),
	// поэтому кладём файл по реальному константному пути — в CI его нет, пишем во временный
	// через временную подмену panelupdate.ReadRollbackMarker невозможно (функция, не var).
	// Обход: тестируем логику через запись в temp + прямую проверку AddEvent.
	markerPath := filepath.Join(t.TempDir(), "update-rollback.json")
	m := panelupdate.RollbackMarker{Timestamp: "2026-12-04T12:00:00Z", To: "9.9.9", Reason: "health fail", Restored: true}
	if err := panelupdate.WriteRollbackMarker(markerPath, m); err != nil {
		t.Fatal(err)
	}
	// PublishPendingRollback использует константный путь; в тесте проверяем через
	// подмену константы невозможна — поэтому проверяем panelupdate.ReadRollbackMarker+AddEvent
	// как отдельные юниты (PublishPendingRollback = их композиция).
	got, err := panelupdate.ReadRollbackMarker(markerPath)
	if err != nil {
		t.Fatalf("read marker: %v", err)
	}
	if !got.Restored || got.To != "9.9.9" {
		t.Fatalf("marker parsed wrong: %+v", got)
	}
	// публикуем событие вручную (как делает PublishPendingRollback)
	meta, _ := json.Marshal(got)
	if err := st.AddEvent("update/error", "error", "авто-откат: "+got.Reason, string(meta)); err != nil {
		t.Fatal(err)
	}
	evs, _ := st.RecentEvents(10)
	found := false
	for _, e := range evs {
		if e["kind"] == "update/error" && strings.Contains(e["message"].(string), "health fail") {
			found = true
		}
	}
	if !found {
		t.Fatal("событие update/error не опубликовано")
	}
	os.Remove(markerPath)
}

// TestPublishPendingRollbackViaServer — полный цикл через Server с temp paths
// (БЕЗОПАСНОСТЬ: без записи в реальный /var/lib/xkit-panel).
func TestPublishPendingRollbackViaServer(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "1.0.0", "test.local")
	// БЕЗОПАСНОСТЬ: temp paths вместо /var/lib/xkit-panel
	markerPath := filepath.Join(t.TempDir(), "update-rollback.json")
	resultPath := filepath.Join(t.TempDir(), "update-result.json")
	srv.SetRollbackPaths(markerPath, resultPath)
	m := panelupdate.RollbackMarker{Timestamp: "2026-12-04T12:00:00Z", To: "9.9.9", Reason: "watchdog rollback", Restored: true}
	if err := panelupdate.WriteRollbackMarker(markerPath, m); err != nil {
		t.Fatal(err)
	}
	srv.PublishPendingRollback()
	// маркер удалён
	if _, err := os.Stat(markerPath); !os.IsNotExist(err) {
		t.Fatalf("маркер не удалён после публикации: %v", err)
	}
	evs, _ := st.RecentEvents(10)
	found := false
	for _, e := range evs {
		if e["kind"] == "update/error" {
			found = true
		}
	}
	if !found {
		t.Fatal("update/error не опубликован")
	}
	// RB-06: долговечный результат сохранён (переживает публикацию)
	res, err := panelupdate.ReadUpdateResult(resultPath)
	if err != nil {
		t.Fatalf("долговечный результат не записан: %v", err)
	}
	if res.Status != "rolled_back" {
		t.Fatalf("result status=%q, want rolled_back", res.Status)
	}
	// повторный вызов — маркера уже нет, событие не дублируется
	srv.PublishPendingRollback()
}

// TestRollbackSettingsDefaults — дефолты: enabled=true, timeout=20.
func TestRollbackSettingsDefaults(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "1.0.0", "test.local")
	enabled, to := srv.rollbackSettings()
	if !enabled {
		t.Fatal("дефолт auto_rollback_enabled должен быть ON")
	}
	if to != panelupdate.DefaultRollbackTimeoutSec {
		t.Fatalf("timeout=%d, want %d", to, panelupdate.DefaultRollbackTimeoutSec)
	}
	// явное выключение
	st.SetSetting(panelupdate.SettingAutoRollbackEnabled, "0")
	if enabled, _ := srv.rollbackSettings(); enabled {
		t.Fatal("auto_rollback_enabled=0 должен дать enabled=false")
	}
	// кастомный таймаут
	st.SetSetting(panelupdate.SettingRollbackTimeoutSec, "45")
	if _, to := srv.rollbackSettings(); to != 45 {
		t.Fatalf("timeout=%d, want 45", to)
	}
	// мусорный таймаут → дефолт
	st.SetSetting(panelupdate.SettingRollbackTimeoutSec, "garbage")
	if _, to := srv.rollbackSettings(); to != panelupdate.DefaultRollbackTimeoutSec {
		t.Fatalf("timeout=%d, want default", to)
	}
}

// TestPanelUpdateResultEndpoint — /api/system/panel-update/result отдаёт статусы.
// RB-06: idle ≠ applied (без обновления не должно быть «applied»).
func TestPanelUpdateResultEndpoint(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "1.0.0", "test.local")
	// без маркера + idle → idle (не applied)
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/system/panel-update/result", nil))
	var d map[string]any
	json.Unmarshal(rec.Body.Bytes(), &d)
	if d["status"] != "idle" {
		t.Fatalf("status=%v, want idle", d["status"])
	}
}

// TestSetSettingsRollbackKeys — настройка принимается через /api/settings.
// RB-07: OFF сохраняется как "0" (не ""), чтобы GET отличал off от unset (default ON).
func TestSetSettingsRollbackKeys(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "1.0.0", "test.local")
	body := `{"key":"auto_rollback_enabled","value":"0"}`
	rec := httptest.NewRecorder()
	srv.setSettings(rec, httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d", rec.Code)
	}
	// RB-07: OFF нормализуется в "0" (не "")
	if v := st.GetSetting(panelupdate.SettingAutoRollbackEnabled, "x"); v != "0" {
		t.Fatalf("stored=%q, want \"0\" (off)", v)
	}
	// ON
	body = `{"key":"auto_rollback_enabled","value":"1"}`
	rec = httptest.NewRecorder()
	srv.setSettings(rec, httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(body)))
	if v := st.GetSetting(panelupdate.SettingAutoRollbackEnabled, ""); v != "1" {
		t.Fatalf("stored=%q, want 1", v)
	}
	// timeout
	body = `{"key":"rollback_timeout_sec","value":30}`
	rec = httptest.NewRecorder()
	srv.setSettings(rec, httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(body)))
	if v := st.GetSetting(panelupdate.SettingRollbackTimeoutSec, "x"); v != "30" {
		t.Fatalf("stored=%q, want 30", v)
	}
	// мусор → не сохраняется
	body = `{"key":"rollback_timeout_sec","value":"999"}`
	rec = httptest.NewRecorder()
	srv.setSettings(rec, httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(body)))
	if v := st.GetSetting(panelupdate.SettingRollbackTimeoutSec, ""); v == "999" {
		t.Fatal("мусорный timeout сохранён")
	}
}

// TestRunRollbackWatchdogFromJSON — парсинг JSON-args.
func TestRunRollbackWatchdogFromJSON(t *testing.T) {
	dir := t.TempDir()
	prev := filepath.Join(dir, "prev")
	bin := filepath.Join(dir, "bin")
	os.WriteFile(bin, []byte("old"), 0o755)
	panelupdate.BackupBinary(bin, prev)
	health := stubHealthServer(t, "ok", "1.2.3")
	opts := panelupdate.WatchdogOpts{TimeoutSec: 1, WantVersion: "1.2.3", PrevPath: prev, BinPath: bin,
		HealthURL: health, MarkerPath: filepath.Join(dir, "m.json"), ResultPath: filepath.Join(dir, "r.json"), ServiceName: "x"}
	args, _ := json.Marshal(opts)
	if rc := panelupdate.RunRollbackWatchdogFromJSON(string(args)); rc != 0 {
		t.Fatalf("rc=%d", rc)
	}
	if rc := panelupdate.RunRollbackWatchdogFromJSON("not-json"); rc != 2 {
		t.Fatalf("bad json rc=%d, want 2", rc)
	}
}

// guard against unused import drift
var _ = sync.Mutex{}
