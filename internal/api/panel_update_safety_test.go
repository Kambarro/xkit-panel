package api

// Тесты безопасного обновления панели (main/dev channels, tag pinning, backup/restore).
// Дефекты #1 (stable/prerelease), #2 (watchdog failure leaves NEW), #3 в panelupdate_test.go.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

// fakePanelELF — минимальный валидный ELF (x86_64) для тестов panelUpdateDownload.
// После добавления ValidateBinary в fetch, fake download обязан отдавать ELF.
func fakePanelELF() []byte {
	hdr := make([]byte, 64)
	hdr[0] = 0x7f
	hdr[1] = 'E'
	hdr[2] = 'L'
	hdr[3] = 'F'
	hdr[4] = 2 // ELFCLASS64
	hdr[5] = 1 // ELFDATA2LSB
	hdr[6] = 1 // EV_CURRENT
	// e_type=ET_DYN, e_machine=EM_X86_64, e_version=1
	hdr[16] = 3; hdr[18] = 0x3e
	hdr[20] = 1
	return hdr
}

// seedMixedReleases — стабильный + prerelease в кеше (для тестов выбора канала).
// Ключи :5 (githubReleasesFull n+4) и :1 (panelUpdateApply n=1) засеваются одинаково.
func seedMixedReleases(t *testing.T, repo string, rels []githubRelease) {
	t.Helper()
	ghCache.Lock()
	if ghCache.m == nil {
		ghCache.m = map[string]ghCacheEntry{}
	}
	old5 := ghCache.m[repo+":5"]
	old1 := ghCache.m[repo+":1"]
	old14 := ghCache.m[repo+":14"]
	ghCache.m[repo+":5"] = ghCacheEntry{rels: rels, ts: time.Now()}
	ghCache.m[repo+":1"] = ghCacheEntry{rels: rels, ts: time.Now()}
	ghCache.m[repo+":14"] = ghCacheEntry{rels: rels, ts: time.Now()}
	ghCache.Unlock()
	t.Cleanup(func() {
		ghCache.Lock()
		defer ghCache.Unlock()
		ghCache.m[repo+":5"] = old5
		ghCache.m[repo+":1"] = old1
		ghCache.m[repo+":14"] = old14
	})
}

func TestPanelUpdateFivePreviews(t *testing.T) {
	const repo = "kambarro/xkit-panel"
	releases := []githubRelease{}
	for i := 5; i > 0; i-- {
		releases = append(releases, githubRelease{Tag: fmt.Sprintf("2.1.4-dev.%d", i), Prerelease: true})
	}
	seedMixedReleases(t, repo, releases)
	ghCache.Lock()
	ghCache.m[repo+":14"] = ghCacheEntry{rels: append(releases, githubRelease{Tag: "2.1.3"}), ts: time.Now()}
	ghCache.Unlock()
	srv := NewServer(testStoreAPI(t), nil, "2.1.2", "test.local")
	w := httptest.NewRecorder()
	srv.panelUpdateCheck(w, httptest.NewRequest(http.MethodGet, "/api/system/panel-update", nil))
	var got struct {
		Latest    string `json:"latest"`
		Available bool   `json:"update_available"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Latest != "2.1.3" || !got.Available {
		t.Fatalf("stable release after five previews: %+v, %v", got, err)
	}

	// The unpinned legacy POST must choose exactly what the check offered.
	isolateRestoreLock(t)
	old := panelUpdateDownload
	t.Cleanup(func() { panelUpdateDownload = old })
	panelUpdateDownload = func(string, string, string) error { return fmt.Errorf("stop before download") }
	applied := httptest.NewRecorder()
	srv.panelUpdateApply(applied, httptest.NewRequest(http.MethodPost, "/api/system/panel-update", nil))
	if applied.Code != http.StatusOK {
		t.Fatalf("automatic MAIN selection: HTTP %d", applied.Code)
	}
	waitPanelUpdateStatus(t, srv, "error")
	selection := panelUpdateResponse(t, applied)
	if selection["version"] != got.Latest || selection["channel"] != "main" {
		t.Fatalf("expected MAIN %s, got %v / %v", got.Latest, selection["channel"], selection["version"])
	}
}

// TestStablePanelUpdateDoesNotSelectPrerelease — дефект #1:
// panelUpdateCheck отдаёт стабильный 8.0.0, panelUpdateApply не должен выбирать
// prerelease 9.0.0. Оба должны использовать стабильный канал.
func TestStablePanelUpdateDoesNotSelectPrerelease(t *testing.T) {
	srv := NewServer(testStoreAPI(t), nil, "7.0.0", "test.local")
	seedMixedReleases(t, "kambarro/xkit-panel", []githubRelease{
		{Tag: "9.0.0", Prerelease: true},
		{Tag: "8.0.0", Prerelease: false},
	})

	// check → stable 8.0.0
	check := httptest.NewRecorder()
	srv.panelUpdateCheck(check, httptest.NewRequest(http.MethodGet, "/api/system/panel-update", nil))
	var listed struct{ Latest string `json:"latest"` }
	if err := json.NewDecoder(check.Body).Decode(&listed); err != nil {
		t.Fatal(err)
	}
	if listed.Latest != "8.0.0" {
		t.Fatalf("check offered %q, want stable 8.0.0", listed.Latest)
	}

	// apply → must select 8.0.0, not prerelease 9.0.0
	var wg sync.WaitGroup
	wg.Add(1)
	prevDownload := panelUpdateDownload
	panelUpdateDownload = func(string, string, string) error { defer wg.Done(); return fmt.Errorf("stop before download") }
	defer func() { wg.Wait(); panelUpdateDownload = prevDownload }()

	applied := httptest.NewRecorder()
	srv.panelUpdateApply(applied, httptest.NewRequest(http.MethodPost, "/api/system/panel-update", nil))
	var target struct{ Version string `json:"version"` }
	if err := json.NewDecoder(applied.Body).Decode(&target); err != nil {
		t.Fatal(err)
	}
	t.Logf("offered stable=%s, selected install=%s, HTTP=%d", listed.Latest, target.Version, applied.Code)
	if target.Version != "8.0.0" {
		t.Fatalf("stable update offered %q but selected prerelease %q", listed.Latest, target.Version)
	}
}

// TestWatchdogFailureRestoresOriginalBinary — дефект #2 (адаптирован под
// независимый job): handler НЕ выполняет in-process install/restore — установку
// и watchdog делает worker. При ошибке запуска jobStart → HTTP 500 + status error,
// бинарник НЕ тронут (остаётся OLD), legacy in-process seams (вкл. Restore) не
// вызваны. Гарантия "failed update leaves OLD binary" на уровне worker —
// panelupdate.TestIndependentWorkerFailedNewStartRestoresOldBuildAndDB.
func TestWatchdogFailureRestoresOriginalBinary(t *testing.T) {
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	d := t.TempDir()
	t.Setenv("XKIT_DB", filepath.Join(d, "panel.db")) // изолируем restore lock
	binPath := filepath.Join(d, "installed")
	stagedPath := filepath.Join(d, "staged")
	if err := os.WriteFile(binPath, []byte("OLD"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stagedPath, []byte("NEW"), 0755); err != nil {
		t.Fatal(err)
	}
	// ready + verified SHA256: install дойдёт до panelUpdateJobStart (не 409 по hash).
	srv.panelUpdateMu.Lock()
	srv.panelUpdate = panelUpdateState{Status: "ready", Version: "2.0.0", BinPath: stagedPath, Channel: "main", SHA256: "deadbeef"}
	srv.panelUpdateMu.Unlock()

	installCalls, restartCalls, backupCalls, spawnCalls := stubLegacyInProcessSeams(t)
	var restoreCalls int32
	oldRestore := panelupdate.Restore
	t.Cleanup(func() { panelupdate.Restore = oldRestore })
	panelupdate.Restore = func(string, string) error { atomic.AddInt32(&restoreCalls, 1); return nil }

	// jobStart падает — имитация сбоя запуска независимого worker.
	oldJobStart := panelUpdateJobStart
	t.Cleanup(func() { panelUpdateJobStart = oldJobStart })
	panelUpdateJobStart = func(*Server, panelUpdateState) (string, error) {
		return "", fmt.Errorf("worker launch failed")
	}

	w := httptest.NewRecorder()
	srv.panelUpdateInstall(w, httptest.NewRequest(http.MethodPost, "/api/system/panel-update/install", nil))
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("launch error: HTTP=%d, want 500 (body=%s)", w.Code, w.Body.String())
	}
	srv.panelUpdateMu.Lock()
	status := srv.panelUpdate.Status
	srv.panelUpdateMu.Unlock()
	if status != "error" {
		t.Fatalf("status=%q, want error after launch failure", status)
	}
	// бинарник не тронут — handler не устанавливает in-process.
	b, err := os.ReadFile(binPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "OLD" {
		t.Fatalf("failed update left binary %q, want OLD (handler не должен ставить in-process)", b)
	}
	// legacy in-process seams не вызваны (включая Restore).
	if atomic.LoadInt32(installCalls) != 0 || atomic.LoadInt32(restartCalls) != 0 ||
		atomic.LoadInt32(backupCalls) != 0 || atomic.LoadInt32(spawnCalls) != 0 ||
		atomic.LoadInt32(&restoreCalls) != 0 {
		t.Fatalf("in-process seams вызваны при launch failure: install=%d restart=%d backup=%d spawn=%d restore=%d",
			atomic.LoadInt32(installCalls), atomic.LoadInt32(restartCalls),
			atomic.LoadInt32(backupCalls), atomic.LoadInt32(spawnCalls), atomic.LoadInt32(&restoreCalls))
	}
}
