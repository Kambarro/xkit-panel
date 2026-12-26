package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSetupStatusAfterEmptyRestore(t *testing.T) {
	old := statusFilePath
	statusFilePath = "" // use this fixture's XKIT_DB, not another test's override
	t.Cleanup(func() { statusFilePath = old })
	st := testStoreAPI(t)
	t.Setenv("XKIT_DB", filepath.Join(t.TempDir(), "panel.db"))
	if err := st.SetSetting("wizard_progress", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("wizard_done", "1"); err != nil {
		t.Fatal(err)
	}
	const unit = "xkit-restore-125"
	if err := os.WriteFile(resolvedStatusFilePath()+".wizard", []byte(unit), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeStatusFile(`{"state":"done","unit":"` + unit + `"}`); err != nil {
		t.Fatal(err)
	}
	state := readSetup(t, NewServer(st, nil, "test", "test.local"))
	if state["wizard_step"] != float64(0) || state["wizard_done"] != true || state["has_clients"] != false || state["restore_unit"] != unit {
		t.Fatal("restore receipt missing or clean setup resumed after DB swap")
	}
}

func TestRestoreStatusProbeCannotOverwriteNewResult(t *testing.T) {
	old, originalProbe := statusFilePath, restoreUnitProbe
	t.Cleanup(func() { statusFilePath, restoreUnitProbe = old, originalProbe })
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "test", "test.local")
	for _, next := range []string{"xkit-restore-123", "xkit-restore-456"} {
		writeStatusRaw(t, "running", "xkit-restore-123", time.Now().UTC().Format(time.RFC3339))
		restoreUnitProbe = func(string, time.Duration) (string, string, error) {
			writeStatusRaw(t, "done", next, "")
			return "failed", "failed", nil
		}
		for range 2 {
			d := getStatus(t, srv)
			if d["state"] != "done" || d["unit"] != next {
				t.Fatal("a delayed probe replaced a newer status")
			}
		}
	}
}

func TestRestoreWizardStaleRunningRequiresLiveUnit(t *testing.T) {
	old := statusFilePath
	t.Cleanup(func() { statusFilePath = old })
	statusFilePath = ""
	t.Setenv("XKIT_DB", filepath.Join(t.TempDir(), "custom.db"))
	statusFilePath = resolvedStatusFilePath()
	const unit = "xkit-restore-123"
	writeStatusRaw(t, "running", unit, time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	if wizardRestoreUnit() != "" {
		t.Fatal("legacy job resumed without a marker")
	}
	if err := os.WriteFile(statusFilePath+".wizard", []byte(unit), 0600); err != nil {
		t.Fatal(err)
	}
	withFakeProbe(t, "active", "running", nil)
	if wizardRestoreUnit() != unit {
		t.Fatal("long running unit disappeared")
	}
	// The update worker also holds this lock. It does not identify a restore.
	lock, err := os.Create(restoreDBPath() + ".restore.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	withFakeProbe(t, "inactive", "dead", nil)
	if wizardRestoreUnit() != "" {
		t.Fatal("unrelated lock revived a dead unit")
	}
}

func startStaleRestore(t *testing.T) (*Server, *[]launchCall) {
	t.Helper()
	resetRestoreState()
	old, probe := statusFilePath, restoreUnitProbe
	t.Cleanup(func() { statusFilePath, restoreUnitProbe = old, probe; resetRestoreState() })
	t.Setenv("XKIT_DB", filepath.Join(t.TempDir(), "panel.db"))
	statusFilePath = defaultStatusFilePath()
	srv := NewServer(testStoreAPI(t), nil, "test", "test.local")
	calls := withFakeLauncher(t, nil)
	seedPendingToken(t, "first")
	seedPendingToken(t, "retry")
	if rec := postApply(t, srv, "first"); rec.Code != 200 {
		t.Fatal(rec.Body.String())
	}
	unit := (*calls)[0].unit
	if err := os.WriteFile(statusFilePath+".wizard", []byte(unit), 0600); err != nil {
		t.Fatal(err)
	}
	started := time.Now().Add(-6 * time.Minute).UTC().Format(time.RFC3339)
	writeStatusRaw(t, "running", unit, started)
	return srv, calls
}

func TestRestoreWizardRetryAfterDeadUnit(t *testing.T) {
	srv, calls := startStaleRestore(t)
	unit := (*calls)[0].unit
	withFakeProbe(t, "inactive", "dead", nil)
	if got := readSetup(t, srv)["restore_unit"]; got != "" {
		t.Fatalf("stale unit offered on login: %v", got)
	}
	// No /restore/status poll: the tab was closed before the unit died.
	if rec := postApply(t, srv, "retry"); rec.Code != 200 || len(*calls) != 2 {
		t.Fatalf("retry after dead unit: %d %s", rec.Code, rec.Body.String())
	}
	if got := getStatus(t, srv); got["state"] != "running" || got["unit"] != (*calls)[1].unit || got["unit"] == unit {
		t.Fatalf("wrong job after retry: %v", got)
	}
	if rec := postApply(t, srv, "retry"); rec.Code != 410 || len(*calls) != 2 {
		t.Fatal("retry token was not consumed exactly once")
	}
}

func TestRestoreRetryRechecksUnitAndLock(t *testing.T) {
	srv, calls := startStaleRestore(t)
	unit := (*calls)[0].unit
	blocked := func() {
		t.Helper()
		if rec := postApply(t, srv, "retry"); rec.Code != 409 || len(*calls) != 1 {
			t.Fatalf("unsafe retry: %d %s", rec.Code, rec.Body.String())
		}
	}
	for _, state := range []string{"active", "activating", "deactivating", "reloading"} {
		withFakeProbe(t, state, "", nil)
		blocked()
	}
	withFakeProbe(t, "", "", os.ErrDeadlineExceeded)
	blocked()
	lock, err := os.Create(restoreDBPath() + ".restore.lock")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	restoreUnitProbe = func(id string, _ time.Duration) (string, string, error) {
		if id != unit {
			t.Fatalf("probed %q instead of current unit", id)
		}
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		return "inactive", "dead", nil
	}
	blocked()
	if got := getStatus(t, srv); got["state"] != "running" || got["unit"] != unit {
		t.Fatalf("probe overwrote status under lock: %v", got)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	restoreUnitProbe = func(string, time.Duration) (string, string, error) {
		writeStatusRaw(t, "done", "xkit-restore-999", "")
		return "failed", "", nil
	}
	blocked()
	if got := getStatus(t, srv); got["unit"] != "xkit-restore-999" || got["state"] != "done" {
		t.Fatalf("retry replaced another unit: %v", got)
	}
}

func TestRestoreUnitBoundBeforeApplyResponse(t *testing.T) {
	resetRestoreState()
	prev := statusFilePath
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	t.Cleanup(func() { statusFilePath = prev; resetRestoreState() })
	srv := NewServer(testStoreAPI(t), nil, "test", "test.local")
	calls := withFakeLauncher(t, nil)
	withFakeProbe(t, "active", "running", nil)
	data := buildRestoreArchiveBytes(t, makeArchiveDB(t, "fixture"), "test", "test.local")
	_, first := postAnalyze(t, srv, data, "backup.tar.gz")
	_, second := postAnalyze(t, srv, data, "backup.tar.gz")
	unit, _ := first["unit"].(string)
	if !restoreUnitRe.MatchString(unit) || unit == second["unit"] || getStatus(t, srv)["state"] != "idle" {
		t.Fatal("analysis must reserve a distinct unit without publishing status")
	}
	apply := func(expected string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{"archive_path": first["archive_path"], "unit": expected})
		req := httptest.NewRequest(http.MethodPost, "/api/restore/apply", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Router().ServeHTTP(rec, req)
		return rec
	}
	if apply(second["unit"].(string)).Code != 409 || len(*calls) != 0 {
		t.Fatal("accepted unit from another upload")
	}
	rec := apply(unit)
	// The browser may lose this response; only the earlier analysis is available.
	if rec.Code != 200 || len(*calls) != 1 || (*calls)[0].unit != unit || getStatus(t, srv)["unit"] != unit {
		t.Fatal("unit changed between analysis, launch and status")
	}
	if strings.Contains((*calls)[0].staged, first["archive_path"].(string)) {
		t.Fatal("opaque token leaked into the staged path")
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got["unit"] != unit || got["ok"] != true {
		t.Fatal("missing launch receipt")
	}
	if apply(unit).Code != 410 || len(*calls) != 1 {
		t.Fatal("reapplied a consumed token")
	}
	resetRestoreState() // simulate a new process after a DB swap
	now := time.Now().UTC()
	if wizardRestoreUnit() != unit {
		t.Fatal("lost the running operation across restart")
	}
	for _, tc := range []struct {
		state, id string
		age       time.Duration
		want      string
	}{
		{"done", unit, time.Minute, unit}, {"error", unit, time.Minute, unit},
		{"done", unit, 6 * time.Minute, ""}, {"error", unit, 6 * time.Minute, ""},
		{"done", unit, -time.Hour, ""}, {"done", second["unit"].(string), 0, ""},
		{"running", "xkit-restore-9", 0, ""}, {"running", "", 0, ""}, {"idle", unit, 0, ""},
	} {
		stamp := now.Add(-tc.age).Format(time.RFC3339)
		doc, _ := json.Marshal(map[string]string{"state": tc.state, "unit": tc.id, "finished_at": stamp, "started_at": stamp})
		if err := os.WriteFile(statusFilePath, doc, 0600); err != nil {
			t.Fatal(err)
		}
		if wizardRestoreUnit() != tc.want {
			t.Errorf("resume mismatch: %+v", tc)
		}
	}
}
