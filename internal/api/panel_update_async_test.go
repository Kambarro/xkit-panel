package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

func seedPanelUpdateRelease(t *testing.T) {
	t.Helper()
	ghCache.Lock()
	old := ghCache.m
	ghCache.m = map[string]ghCacheEntry{
		"kambarro/xkit-panel:1": {rels: []githubRelease{{Tag: "9.9.9"}}, ts: time.Now()},
	}
	ghCache.Unlock()
	t.Cleanup(func() {
		ghCache.Lock()
		ghCache.m = old
		ghCache.Unlock()
	})
}

func waitPanelUpdateStatus(t *testing.T, srv *Server, want string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.panelUpdateMu.Lock()
		status := srv.panelUpdate.Status
		srv.panelUpdateMu.Unlock()
		if status == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("статус не стал %q", want)
}

func panelUpdateResponse(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("JSON: %v; body=%s", err, rec.Body.String())
	}
	return got
}

func TestPanelUpdateAsyncStages(t *testing.T) {
	seedPanelUpdateRelease(t)
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	finishDownload := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(finishDownload)

	oldDownload, oldInstall, oldRestart := panelUpdateDownload, panelUpdateInstall, panelUpdateRestart
	t.Cleanup(func() {
		panelUpdateDownload, panelUpdateInstall, panelUpdateRestart = oldDownload, oldInstall, oldRestart
	})
	panelUpdateDownload = func(_, _, path string) error {
		if err := os.WriteFile(path, []byte("new panel"), 0600); err != nil {
			return err
		}
		close(started)
		<-release
		return nil
	}
	installCalls := 0
	panelUpdateInstall = func(string) error { installCalls++; return nil }
	restarted := make(chan struct{}, 1)
	var restartFired int32
	panelUpdateRestart = func() { atomic.StoreInt32(&restartFired, 1); restarted <- struct{}{} }
	// RB-02/RB-03: stub backup+spawnwatchdog — иначе реальный panelupdate.BackupBinary
	// обращается к /usr/local/bin/xkit-panel и блокирует install при ошибке.
	oldBackup, oldSpawn := panelupdate.Backup, panelupdate.SpawnWatchdog
	t.Cleanup(func() {
		// БЕЗОПАСНОСТЬ: ждём delayed-restart goroutine перед восстановлением stub.
		// Если restart уже отработал (restartFired==1), пропускаем ожидание.
		if atomic.LoadInt32(&restartFired) == 0 {
			select {
			case <-restarted:
			case <-time.After(3 * time.Second):
			}
		}
		panelupdate.Backup, panelupdate.SpawnWatchdog = oldBackup, oldSpawn
	})
	panelupdate.Backup = func(string, string) error { return nil }
	panelupdate.SpawnWatchdog = func(panelupdate.WatchdogOpts) error { return nil }

	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		srv.panelUpdateApply(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update", nil))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("POST ожидает скачивание вместо немедленного ответа")
	}
	got := panelUpdateResponse(t, rec)
	if rec.Code != http.StatusOK || got["ok"] != true || got["status"] != "downloading" || got["version"] != "9.9.9" {
		t.Fatalf("start: code=%d body=%v", rec.Code, got)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("фоновое скачивание не запущено")
	}

	rec = httptest.NewRecorder()
	srv.panelUpdateApply(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update", nil))
	if got := panelUpdateResponse(t, rec); got["status"] != "downloading" {
		t.Fatalf("повторный start не идемпотентен: %v", got)
	}
	finishDownload()
	waitPanelUpdateStatus(t, srv, "ready")

	srv.panelUpdateMu.Lock()
	binPath := srv.panelUpdate.BinPath
	srv.panelUpdateMu.Unlock()
	if binPath == "" {
		t.Fatal("ready без binPath")
	}
	if _, err := os.Stat(binPath); err != nil {
		t.Fatalf("проверенный бинарь не сохранён: %v", err)
	}

	rec = httptest.NewRecorder()
	srv.panelUpdateInstall(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update/install", nil))
	got = panelUpdateResponse(t, rec)
	if rec.Code != http.StatusOK || got["ok"] != true || got["version"] != "9.9.9" {
		t.Fatalf("install: code=%d body=%v", rec.Code, got)
	}
	waitPanelUpdateStatus(t, srv, "installing")
	rec = httptest.NewRecorder()
	srv.panelUpdateInstall(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update/install", nil))
	if rec.Code != http.StatusConflict || installCalls != 1 {
		t.Fatalf("дубль install: code=%d calls=%d", rec.Code, installCalls)
	}
	if _, err := os.Stat(binPath); !os.IsNotExist(err) {
		t.Fatalf("временный бинарь не удалён после установки: %v", err)
	}
	select {
	case <-restarted:
	case <-time.After(2 * time.Second):
		t.Fatal("отложенный restart не вызван")
	}
}

func TestPanelUpdateDownloadErrorAndRetry(t *testing.T) {
	seedPanelUpdateRelease(t)
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	oldDownload := panelUpdateDownload
	t.Cleanup(func() { panelUpdateDownload = oldDownload })
	panelUpdateDownload = func(_, _, _ string) error { return errors.New("network down") }

	rec := httptest.NewRecorder()
	srv.panelUpdateApply(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update", nil))
	if got := panelUpdateResponse(t, rec); got["status"] != "downloading" {
		t.Fatalf("start: %v", got)
	}
	waitPanelUpdateStatus(t, srv, "error")
	rec = httptest.NewRecorder()
	srv.panelUpdateStatus(rec, httptest.NewRequest(http.MethodGet, "/api/system/panel-update/status", nil))
	got := panelUpdateResponse(t, rec)
	if got["status"] != "error" || !strings.Contains(got["error"].(string), "network down") {
		t.Fatalf("error status: %v", got)
	}

	panelUpdateDownload = func(_, _, path string) error { return os.WriteFile(path, []byte("retry"), 0600) }
	rec = httptest.NewRecorder()
	srv.panelUpdateApply(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update", nil))
	if got := panelUpdateResponse(t, rec); got["status"] != "downloading" {
		t.Fatalf("retry: %v", got)
	}
	waitPanelUpdateStatus(t, srv, "ready")
	srv.panelUpdateMu.Lock()
	binPath := srv.panelUpdate.BinPath
	srv.panelUpdateMu.Unlock()
	if binPath != "" {
		os.Remove(binPath)
		os.Remove(filepath.Dir(binPath))
	}
}

func TestPanelUpdateAsyncRoutes(t *testing.T) {
	srv := (&Server{}).Router()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/system/panel-update/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status: code=%d body=%s", rec.Code, rec.Body.String())
	}
	got := panelUpdateResponse(t, rec)
	if got["status"] != "idle" {
		t.Fatalf("начальный статус: %v", got)
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update/install", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("POST install без ready: code=%d body=%s", rec.Code, rec.Body.String())
	}
}
