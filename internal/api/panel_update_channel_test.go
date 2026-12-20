package api

// Тесты channel selection (main/dev), tag pinning, arch validation в fetch flow.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
)

// makeFakeELFAPI создаёт минимальный ELF для тестов arch validation.
func makeFakeELFAPI(path string, machine uint16) error {
	hdr := make([]byte, 64)
	hdr[0] = 0x7f
	hdr[1] = 'E'
	hdr[2] = 'L'
	hdr[3] = 'F'
	hdr[4] = 2 // ELFCLASS64
	hdr[5] = 1 // ELFDATA2LSB
	hdr[6] = 1 // EV_CURRENT
	binary.LittleEndian.PutUint16(hdr[16:], 3)        // ET_DYN
	binary.LittleEndian.PutUint16(hdr[18:], machine)  // e_machine
	binary.LittleEndian.PutUint32(hdr[20:], 1)        // e_version
	return os.WriteFile(path, hdr, 0755)
}

// TestPanelUpdateApplyWithChannelMain — POST {channel:main} выбирает stable.
// Без body — backward compat: тоже latest stable.
func TestPanelUpdateApplyWithChannelMain(t *testing.T) {
	srv := NewServer(testStoreAPI(t), nil, "7.0.0", "test.local")
	seedMixedReleases(t, "kambarro/xkit-panel", []githubRelease{
		{Tag: "9.0.0", Prerelease: true},
		{Tag: "8.0.0", Prerelease: false},
	})

	prevDownload := panelUpdateDownload
	var dlWg sync.WaitGroup
	dlWg.Add(1)
	defer func() { dlWg.Wait(); panelUpdateDownload = prevDownload }()
	panelUpdateDownload = func(string, string, string) error { defer dlWg.Done(); return fmt.Errorf("stop") }

	// POST with channel=main
	rec := httptest.NewRecorder()
	srv.panelUpdateApply(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update",
		strings.NewReader(`{"channel":"main"}`)))
	var got map[string]any
	json.Unmarshal(rec.Body.Bytes(), &got)
	if got["version"] != "8.0.0" {
		t.Fatalf("channel=main should select stable 8.0.0, got %v", got["version"])
	}
	if got["channel"] != "main" {
		t.Fatalf("channel should be reflected in response, got %v", got["channel"])
	}
}

// TestPanelUpdateApplyWithTagPinsSpecificRelease — POST {channel:main,tag:7.5.0}
// выбирает указанный тег, не auto-latest.
func TestPanelUpdateApplyWithTagPinsSpecificRelease(t *testing.T) {
	srv := NewServer(testStoreAPI(t), nil, "7.0.0", "test.local")
	seedMixedReleases(t, "kambarro/xkit-panel", []githubRelease{
		{Tag: "9.0.0", Prerelease: true},
		{Tag: "8.0.0", Prerelease: false},
		{Tag: "7.5.0", Prerelease: false},
	})

	prevDownload := panelUpdateDownload
	var dlWg sync.WaitGroup
	dlWg.Add(1)
	defer func() { dlWg.Wait(); panelUpdateDownload = prevDownload }()
	panelUpdateDownload = func(string, string, string) error { defer dlWg.Done(); return fmt.Errorf("stop") }

	rec := httptest.NewRecorder()
	srv.panelUpdateApply(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update",
		strings.NewReader(`{"channel":"main","tag":"7.5.0"}`)))
	var got map[string]any
	json.Unmarshal(rec.Body.Bytes(), &got)
	if got["version"] != "7.5.0" {
		t.Fatalf("pinned tag 7.5.0 should be selected, got %v (auto-latest override?)", got["version"])
	}
}

// TestPanelUpdateApplyRejectsDevTagForMainChannel — dev tag для main → 400.
func TestPanelUpdateApplyRejectsDevTagForMainChannel(t *testing.T) {
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	seedMixedReleases(t, "kambarro/xkit-panel", []githubRelease{
		{Tag: "9.0.0-dev.1", Prerelease: true},
	})

	rec := httptest.NewRecorder()
	srv.panelUpdateApply(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update",
		strings.NewReader(`{"channel":"main","tag":"9.0.0-dev.1"}`)))
	if rec.Code < 400 {
		t.Fatal("dev tag for main channel must be rejected")
	}
}

// TestPanelUpdateApplyRejectsInjectionTag — shell injection через tag → 400.
func TestPanelUpdateApplyRejectsInjectionTag(t *testing.T) {
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	seedMixedReleases(t, "kambarro/xkit-panel", []githubRelease{
		{Tag: "8.0.0", Prerelease: false},
	})

	bad := []string{`8.0.0; rm -rf /`, `8.0.0$(whoami)`, `'; DROP TABLE--`}
	for _, tag := range bad {
		rec := httptest.NewRecorder()
		srv.panelUpdateApply(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update",
			strings.NewReader(fmt.Sprintf(`{"channel":"main","tag":%q}`, tag))))
		if rec.Code < 400 {
			t.Fatalf("injection tag %q must be rejected", tag)
		}
	}
}

// TestPanelUpdateFetchValidatesArchBeforeReady — после download+verify,
// ValidateBinary проверяет ELF/arch. Wrong arch → error, не ready.
func TestPanelUpdateFetchValidatesArchBeforeReady(t *testing.T) {
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	seedMixedReleases(t, "kambarro/xkit-panel", []githubRelease{
		{Tag: "8.0.0", Prerelease: false},
	})

	// stub download: writes correct ELF (x86_64)
	prevDownload := panelUpdateDownload
	defer func() { panelUpdateDownload = prevDownload }()
	panelUpdateDownload = func(_, assetName, path string) error {
		return makeFakeELFAPI(path, 0x3e) // x86_64
	}
	// panelUpdateInspect — иначе InspectBuild exec'ит 64-байтный fake ELF → error,
	// и fetch не достигает ready. ValidateBinary проходит ДО inspect (arch верный).
	stubPanelUpdateInspect(t)

	srv.panelUpdateMu.Lock()
	srv.panelUpdate = panelUpdateState{Status: "downloading", Version: "8.0.0"}
	srv.panelUpdateMu.Unlock()

	srv.panelUpdateFetch("8.0.0", "xkit-panel-linux-64")
	waitPanelUpdateStatus(t, srv, "ready")

	// Now wrong arch: arm64 ELF for linux-64
	panelUpdateDownload = func(_, assetName, path string) error {
		return makeFakeELFAPI(path, 0xb7) // aarch64 — wrong for linux-64
	}
	srv.panelUpdateMu.Lock()
	srv.panelUpdate = panelUpdateState{Status: "downloading", Version: "8.0.0"}
	srv.panelUpdateMu.Unlock()

	srv.panelUpdateFetch("8.0.0", "xkit-panel-linux-64")
	waitPanelUpdateStatus(t, srv, "error")
	srv.panelUpdateMu.Lock()
	errMsg := srv.panelUpdate.Err
	srv.panelUpdateMu.Unlock()
	if !strings.Contains(errMsg, "validate") && !strings.Contains(errMsg, "arch") && !strings.Contains(errMsg, "ELF") {
		t.Fatalf("error should mention arch/ELF validation, got: %s", errMsg)
	}
}

// TestPanelUpdateReleasesByChannel — GET /api/system/panel-update/releases?channel=main|dev
func TestPanelUpdateReleasesByChannel(t *testing.T) {
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	seedMixedReleases(t, "kambarro/xkit-panel", []githubRelease{
		{Tag: "9.0.0-dev.1", Prerelease: true},
		{Tag: "8.0.0", Prerelease: false},
		{Tag: "7.5.0", Prerelease: false},
	})

	// main → stable only
	rec := httptest.NewRecorder()
	srv.panelUpdateReleases(rec, httptest.NewRequest(http.MethodGet,
		"/api/system/panel-update/releases?channel=main", nil))
	var mainList struct{ Stable []string `json:"stable"`; Dev []string `json:"dev"` }
	json.Unmarshal(rec.Body.Bytes(), &mainList)
	if len(mainList.Stable) < 2 {
		t.Fatalf("main channel should list stable releases, got %v", mainList.Stable)
	}
	for _, tag := range mainList.Stable {
		if strings.Contains(tag, "dev") {
			t.Fatalf("main channel must not include dev/prerelease, got %s", tag)
		}
	}

	// dev → prerelease only
	rec = httptest.NewRecorder()
	srv.panelUpdateReleases(rec, httptest.NewRequest(http.MethodGet,
		"/api/system/panel-update/releases?channel=dev", nil))
	var devList struct{ Stable []string `json:"stable"`; Dev []string `json:"dev"` }
	json.Unmarshal(rec.Body.Bytes(), &devList)
	if len(devList.Dev) == 0 {
		t.Fatal("dev channel should list prerelease releases")
	}
	for _, tag := range devList.Dev {
		if !strings.Contains(tag, "dev") {
			t.Fatalf("dev channel must only include prerelease, got %s", tag)
		}
	}
}

// (helper removed — use encoding/json directly)
