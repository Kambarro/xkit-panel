package api

// Тесты wiring master xray update через xrayupdate.ScriptWithOptions.
// Заменяет опасный inline shell script (curl|unzip|systemctl stop/start без backup).
// ScriptWithOptions использует transient systemd-run Type=exec, SHA256 dgst + ELF
// + config test ДО stop, atomic backup/rollback. LockPath делит с restore gate.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestXrayUpdateUsesScriptWithOptions — handler генерирует script через
// xrayupdate.ScriptWithOptions с LockPath = restoreDBPath()+".restore.lock".
func TestXrayUpdateUsesScriptWithOptions(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XKIT_DB", tmp+"/panel.db")

	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	seedMixedReleases(t, "XTLS/Xray-core", []githubRelease{{Tag: "26.11.9"}})

	var capturedScript string
	prevRun := xrayUpdateRun
	defer func() { xrayUpdateRun = prevRun }()
	xrayUpdateRun = func(script string) (string, string, error) {
		capturedScript = script
		return "v26.11.9\n", "", nil
	}

	reconcileCalled := false
	var rcWg sync.WaitGroup
	rcWg.Add(1)
	prevHook := reconcileXrayHook
	defer func() { rcWg.Wait(); reconcileXrayHook = prevHook }()
	reconcileXrayHook = func() { defer rcWg.Done(); reconcileCalled = true }

	w := httptest.NewRecorder()
	srv.systemUpdate(w, httptest.NewRequest(http.MethodPost, "/api/system/update",
		strings.NewReader(`{"component":"xray","version":"26.11.9"}`)))

	rcWg.Wait() // ждём reconcile goroutine перед проверкой
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(capturedScript, "systemd-run") {
		t.Fatalf("script must use systemd-run, got: %s", capturedScript[:min(200, len(capturedScript))])
	}
	if !strings.Contains(capturedScript, "restore.lock") {
		t.Fatal("LockPath must share with restore gate (restore.lock)")
	}
	if !reconcileCalled {
		t.Fatal("reconcileXray (Reconnect+RestoreInbounds) must be called after success")
	}
}

// TestXrayUpdateFailureStillReconciles — при ошибке restart/rollback
// Reconnect+RestoreInbounds всё равно вызывается (динамические users теряются).
func TestXrayUpdateFailureStillReconciles(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XKIT_DB", tmp+"/panel.db")

	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	seedMixedReleases(t, "XTLS/Xray-core", []githubRelease{{Tag: "26.11.9"}})

	prevRun := xrayUpdateRun
	defer func() { xrayUpdateRun = prevRun }()
	xrayUpdateRun = func(script string) (string, string, error) {
		return "", "start failed: exit 23", errXrayFailed
	}

	var mu sync.Mutex
	reconcileCalled := false
	prevHook := reconcileXrayHook
	defer func() { reconcileXrayHook = prevHook }()
	reconcileXrayHook = func() {
		mu.Lock()
		reconcileCalled = true
		mu.Unlock()
	}

	w := httptest.NewRecorder()
	srv.systemUpdate(w, httptest.NewRequest(http.MethodPost, "/api/system/update",
		strings.NewReader(`{"component":"xray","version":"26.11.9"}`)))

	if w.Code < 400 {
		t.Fatalf("expected error, got %d", w.Code)
	}
	// reconcile runs in goroutine — wait briefly
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		if reconcileCalled {
			mu.Unlock()
			return
		}
		mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("reconcileXray must be called even on failure (rollback loses dynamic users)")
}

// TestXrayPinnedVersionWorksWhenListUnavailable — при недоступном списке релизов
// pinned default (xrayPinnedVersion) должен проходить knownXrayVersion.
func TestXrayPinnedVersionWorksWhenListUnavailable(t *testing.T) {
	// Пустой кеш — список недоступен
	ghCache.Lock()
	old := ghCache.m
	ghCache.m = map[string]ghCacheEntry{}
	ghCache.Unlock()
	t.Cleanup(func() {
		ghCache.Lock()
		ghCache.m = old
		ghCache.Unlock()
	})

	if !knownXrayVersion(xrayPinnedVersion) {
		t.Fatalf("pinned default %s must pass when release list unavailable", xrayPinnedVersion)
	}
	// Не-pinned случайная версия при пустом списке — НЕ проходит
	if knownXrayVersion("99.99.99") {
		t.Fatal("unknown version must not pass when list unavailable (only pinned default allowed)")
	}
}

var errXrayFailed = &xrayTestError{}

type xrayTestError struct{}

func (e *xrayTestError) Error() string { return "exit status 23" }

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
