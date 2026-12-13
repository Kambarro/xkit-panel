package api

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/restore"
)

// ---- helpers shared by lifecycle tests ----

// seedPendingToken — валидный pending token + staged файл + matching hash
// (обходит analyze: lock/apply-проверки идут до касания содержимого архива).
func seedPendingToken(t *testing.T, tok string) {
	t.Helper()
	data := []byte("dummy-staged-archive-" + tok)
	sum := sha256.Sum256(data)
	staged := filepath.Join(filepath.Dir(statusFilePath), "staged-"+tok+".tar.gz")
	if err := os.WriteFile(staged, data, 0600); err != nil {
		t.Fatal(err)
	}
	pendingMu.Lock()
	pending[tok] = pendingArchive{path: staged, hash: hex.EncodeToString(sum[:]), created: time.Now()}
	pendingMu.Unlock()
}

// =====================================================================
// Cycle A: durable lock guard after panel restart
// =====================================================================

// TestRestoreApplyRejectsWhenDurableLockHeldAfterRestart — после рестарта панели
// in-memory running=false, а предыдущий core job ещё держит durable flock рядом
// с БД. API должен отклонить apply 409 ДО запуска, даже если status-файл поддельно
// говорит "done" (старый). Read-only probe lock-файла не создаёт его. Токен не
// consumed — повтор допустим после освобождения lock. Реальных host-путей нет.
func TestRestoreApplyRejectsWhenDurableLockHeldAfterRestart(t *testing.T) {
	resetRestoreState()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "panel.db")
	t.Setenv("XKIT_DB", dbPath)
	statusFilePath = filepath.Join(tmp, "restore-status.json")

	// Поддельный старый "done" — доказывает, что durable lock приоритетнее и
	// running=false (после рестарта), и stale-clearing по status=done.
	os.WriteFile(statusFilePath, []byte(`{"state":"done","finished_at":"`+time.Now().UTC().Format(time.RFC3339)+`"}`), 0644)

	// Держим durable flock рядом с БД (имитация core job, выжившего после рестарта).
	// Probe НЕ должен создавать файл — он уже есть.
	lockPath := dbPath + ".restore.lock"
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatalf("open lock: %v", err)
	}
	t.Cleanup(func() { lf.Close() })
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatalf("flock: %v", err)
	}

	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	seedPendingToken(t, "locktok")
	calls := withFakeLauncher(t, nil)
	rec := postApply(t, srv, "locktok")
	if rec.Code != http.StatusConflict {
		t.Fatalf("apply with held durable lock = %d, want 409; body=%s", rec.Code, rec.Body.String())
	}
	if len(*calls) != 0 {
		t.Errorf("launcher called %d times, want 0 (lock rejects before launch)", len(*calls))
	}
	// токен НЕ consumed — повтор допустим после освобождения lock.
	pendingMu.Lock()
	_, stillThere := pending["locktok"]
	pendingMu.Unlock()
	if !stillThere {
		t.Error("token consumed despite lock rejection (retry must be allowed)")
	}
	runMu.Lock()
	r := running
	runMu.Unlock()
	if r {
		t.Error("running flag set despite lock rejection")
	}
}

// TestRestoreLockProbeMissingFileIsFalse — default (нет lock-файла) → не занят.
// Read-only probe не создаёт файл.
func TestRestoreLockProbeMissingFileIsFalse(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "panel.db")
	if held := restore.RestoreLockHeld(dbPath); held {
		t.Error("missing lock file reported as held")
	}
	if _, err := os.Stat(dbPath + ".restore.lock"); err == nil {
		t.Error("read-only probe created the lock file")
	}
}

// TestRestoreLockProbeHeldIsTrue — lock-файл есть и залочен нами → true.
func TestRestoreLockProbeHeldIsTrue(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "panel.db")
	lockPath := dbPath + ".restore.lock"
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatalf("flock: %v", err)
	}
	if !restore.RestoreLockHeld(dbPath) {
		t.Error("held lock reported as not held")
	}
}

// =====================================================================
// Cycle B: unit identifier in args + durable status JSON
// =====================================================================

// TestRestoreJobArgsSetsUnitEnvAndName — args содержат --unit=<unit>,
// --setenv=XKIT_RESTORE_UNIT=<unit> (CLI status writer читает его), Type=exec,
// restore subcommand и staged-путь. Unit идентификатор durable в одной точке.
func TestRestoreJobArgsSetsUnitEnvAndName(t *testing.T) {
	launchUnit = "xkit-restore-123456"
	args := restoreJobArgs("/tmp/staged.tar.gz")
	joined := strings.Join(args, "\x00")
	must := []string{
		"--unit=xkit-restore-123456",
		"--setenv=XKIT_RESTORE_UNIT=xkit-restore-123456",
		"--property=Type=exec",
		"--collect",
		"restore",
		"/tmp/staged.tar.gz",
	}
	for _, m := range must {
		if !strings.Contains(joined, m) {
			t.Errorf("restoreJobArgs missing %q: %v", m, args)
		}
	}
	if strings.Contains(joined, "Type=simple") {
		t.Error("Type=simple не должен использоваться (raport успеха до exec)")
	}
}

// TestRestoreApplyStatusIncludesUnit — после apply status-файл содержит unit,
// совпадающий с unit, переданным launcher. Unit durable в JSON при каждом write.
func TestRestoreApplyStatusIncludesUnit(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	calls := withFakeLauncher(t, nil)
	archDB := makeArchiveDB(t, "ARCHIVE_HASH")
	ab := buildRestoreArchiveBytes(t, archDB, "1.0.0", "archive.example.com")
	_, got := postAnalyze(t, srv, ab, "backup.tar.gz")
	tok, _ := got["archive_path"].(string)
	if rec := postApply(t, srv, tok); rec.Code != 200 {
		t.Fatalf("apply = %d; %s", rec.Code, rec.Body.String())
	}
	if len(*calls) != 1 {
		t.Fatalf("launcher called %d times, want 1", len(*calls))
	}
	launchedUnit := (*calls)[0].unit
	if !restoreUnitRe.MatchString(launchedUnit) {
		t.Fatalf("launched unit %q не валиден", launchedUnit)
	}
	st := getStatus(t, srv)
	if st["state"] != "running" {
		t.Errorf("state = %v, want running", st["state"])
	}
	statusUnit, _ := st["unit"].(string)
	if statusUnit != launchedUnit {
		t.Errorf("status unit = %q, want %q (launcher unit)", statusUnit, launchedUnit)
	}
}

// =====================================================================
// Cycle C: restoreStatus unit observation (failed/dead/grace/active/probe-err)
// =====================================================================

// withFakeProbe — подменяет restoreUnitProbe (seam для systemctl show).
func withFakeProbe(t *testing.T, active, sub string, err error) {
	t.Helper()
	orig := restoreUnitProbe
	restoreUnitProbe = func(unit string, timeout time.Duration) (string, string, error) {
		return active, sub, err
	}
	t.Cleanup(func() { restoreUnitProbe = orig })
}

// writeStatusRaw — записать status-файл напрямую (для probe/grace-тестов).
func writeStatusRaw(t *testing.T, state, unit, startedAt string) {
	t.Helper()
	doc := `{"state":"` + state + `"`
	if unit != "" {
		doc += `,"unit":"` + unit + `"`
	}
	if startedAt != "" {
		doc += `,"started_at":"` + startedAt + `"`
	}
	doc += "}"
	if err := os.WriteFile(statusFilePath, []byte(doc), 0644); err != nil {
		t.Fatal(err)
	}
}

// TestRestoreStatusFailedUnitTerminalError — status=running + unit, probe=failed
// → response error (job failed). Не пишет ложный done.
func TestRestoreStatusFailedUnitTerminalError(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	writeStatusRaw(t, "running", "xkit-restore-111", time.Now().UTC().Format(time.RFC3339))
	withFakeProbe(t, "failed", "failed", nil)
	st := getStatus(t, srv)
	if st["state"] != "error" {
		t.Errorf("failed unit: state = %v, want error", st["state"])
	}
}

// TestRestoreStatusDeadUnitPastGraceError — мёртвый unit + started_at старее grace
// → terminal error (job умер без core error-write, status не вечный running).
func TestRestoreStatusDeadUnitPastGraceError(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	old := time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339)
	writeStatusRaw(t, "running", "xkit-restore-222", old)
	withFakeProbe(t, "inactive", "dead", nil)
	st := getStatus(t, srv)
	if st["state"] != "error" {
		t.Errorf("dead unit past grace: state = %v, want error", st["state"])
	}
}

// TestRestoreStatusNotFoundUnitPastGraceError — not-found unit (probe="") past
// grace → terminal error.
func TestRestoreStatusNotFoundUnitPastGraceError(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	old := time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339)
	writeStatusRaw(t, "running", "xkit-restore-777", old)
	withFakeProbe(t, "", "", nil) // systemctl show для не-существующего unit → пусто
	st := getStatus(t, srv)
	if st["state"] != "error" {
		t.Errorf("not-found unit past grace: state = %v, want error", st["state"])
	}
}

// TestRestoreStatusDeadUnitWithinGraceRunning — мёртвый unit, но started_at свежий
// (launch ещё в процессе) → НЕ выносим в ошибку, отдаём running.
func TestRestoreStatusDeadUnitWithinGraceRunning(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	writeStatusRaw(t, "running", "xkit-restore-333", time.Now().UTC().Format(time.RFC3339))
	withFakeProbe(t, "inactive", "dead", nil)
	st := getStatus(t, srv)
	if st["state"] != "running" {
		t.Errorf("dead unit within grace: state = %v, want running (launch in progress)", st["state"])
	}
}

// TestRestoreStatusActiveUnitRunning — active/activating → running.
func TestRestoreStatusActiveUnitRunning(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	writeStatusRaw(t, "running", "xkit-restore-444", time.Now().UTC().Format(time.RFC3339))
	withFakeProbe(t, "active", "running", nil)
	st := getStatus(t, srv)
	if st["state"] != "running" {
		t.Errorf("active unit: state = %v, want running", st["state"])
	}
}

// TestRestoreStatusProbeErrorTrustsFile — DBus/timeout ошибка probe → доверяем
// файлу (running), не выносим в ошибку (probe мог просто не ответить).
func TestRestoreStatusProbeErrorTrustsFile(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	writeStatusRaw(t, "running", "xkit-restore-555", time.Now().UTC().Format(time.RFC3339))
	withFakeProbe(t, "", "", fmt.Errorf("dbus connection failed"))
	st := getStatus(t, srv)
	if st["state"] != "running" {
		t.Errorf("probe error: state = %v, want running (trust file)", st["state"])
	}
}

// TestRestoreStatusTerminalErrorPersistedConverges — после terminal error status-
// файл сходится к error (следующий poll без probe-переопределения тоже error).
func TestRestoreStatusTerminalErrorPersistedConverges(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	writeStatusRaw(t, "running", "xkit-restore-888", time.Now().UTC().Format(time.RFC3339))
	withFakeProbe(t, "failed", "failed", nil)
	if st := getStatus(t, srv); st["state"] != "error" {
		t.Fatalf("first poll: state = %v, want error", st["state"])
	}
	// файл теперь error — без probe переопределения restoreStatus отдаёт error.
	orig := restoreUnitProbe
	restoreUnitProbe = func(string, time.Duration) (string, string, error) { return "failed", "failed", nil }
	defer func() { restoreUnitProbe = orig }()
	if st := getStatus(t, srv); st["state"] != "error" {
		t.Errorf("second poll (persisted): state = %v, want error", st["state"])
	}
}

// TestRestoreApplyLaunchFailureWritesUnitInErrorStatus — при сбое launch
// status=error тоже содержит unit (durable). Токен не consumed, retry допустим.
func TestRestoreApplyLaunchFailureWritesUnitInErrorStatus(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	calls := withFakeLauncher(t, fmt.Errorf("systemd-run boom"))
	archDB := makeArchiveDB(t, "ARCHIVE_HASH")
	ab := buildRestoreArchiveBytes(t, archDB, "1.0.0", "archive.example.com")
	_, got := postAnalyze(t, srv, ab, "backup.tar.gz")
	tok, _ := got["archive_path"].(string)
	if rec := postApply(t, srv, tok); rec.Code == 200 {
		t.Fatal("launch failure must not return 200")
	}
	if len(*calls) != 1 {
		t.Fatalf("launcher called %d, want 1", len(*calls))
	}
	failedUnit := (*calls)[0].unit
	st := getStatus(t, srv)
	if st["state"] != "error" {
		t.Errorf("state = %v, want error", st["state"])
	}
	if u, _ := st["unit"].(string); u != failedUnit {
		t.Errorf("error status unit = %q, want %q", u, failedUnit)
	}
	// токен не consumed при failure → retry допустим.
	pendingMu.Lock()
	_, stillThere := pending[tok]
	pendingMu.Unlock()
	if !stillThere {
		t.Error("token consumed on launch failure (retry must be allowed)")
	}
}

// =====================================================================
// Cycle D: status path follows custom XKIT_DB (CLI и API — один json рядом с БД)
// =====================================================================

// TestRestoreApplyStatusPathFollowsCustomDB — при custom XKIT_DB API пишет
// restore-status.json рядом с этой БД (не хардкод /var/lib), и restoreStatus
// читает тот же путь. CLI job (унаследовавший XKIT_DB) пишет туда же.
func TestRestoreApplyStatusPathFollowsCustomDB(t *testing.T) {
	resetRestoreState()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "custom", "panel.db")
	t.Setenv("XKIT_DB", dbPath)
	statusFilePath = "" // resolver → рядом с custom БД
	t.Cleanup(func() { statusFilePath = filepath.Join(t.TempDir(), "restore-status.json") })
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	data := []byte("custom-db-staged")
	sum := sha256.Sum256(data)
	staged := filepath.Join(tmp, "staged.tar.gz")
	if err := os.WriteFile(staged, data, 0600); err != nil {
		t.Fatal(err)
	}
	pendingMu.Lock()
	pending["customtok"] = pendingArchive{path: staged, hash: hex.EncodeToString(sum[:]), created: time.Now()}
	pendingMu.Unlock()
	withFakeLauncher(t, nil)
	if rec := postApply(t, srv, "customtok"); rec.Code != 200 {
		t.Fatalf("apply = %d; %s", rec.Code, rec.Body.String())
	}
	expectedStatus := filepath.Join(filepath.Dir(dbPath), "restore-status.json")
	b, err := os.ReadFile(expectedStatus)
	if err != nil {
		t.Fatalf("status not written next to custom DB at %s: %v", expectedStatus, err)
	}
	if !strings.Contains(string(b), `"running"`) {
		t.Errorf("status content = %s, want state running", string(b))
	}
	// restoreStatus читает тот же путь (resolvedStatusFilePath).
	st := getStatus(t, srv)
	if st["state"] != "running" {
		t.Errorf("restoreStatus state = %v, want running (same path as write)", st["state"])
	}
}
