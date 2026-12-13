package api

// Адаптация под независимый panel update job (2026-12-12).
// Runtime: fetch Download + ValidateBinary + panelUpdateInspect(--build-info) +
// SHA256 -> ready. Install ТОЛЬКО panelUpdateJobStart(s,state) -> job_id; не
// panelUpdateInstall/Backup/SpawnWatchdog in-process. Старые in-process seams
// остались как var (production не вызывает их из handler), тесты подтверждают 0
// вызовов и capture pinned tag/channel/hash.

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
	// :1 (panelUpdateApply githubReleases n=1) И :5 (githubReleases→
	// githubReleasesFull n+4) — после фикса #1 apply использует stable channel.
	rels := []githubRelease{{Tag: "9.9.9"}}
	ghCache.m = map[string]ghCacheEntry{
		"kambarro/xkit-panel:1": {rels: rels, ts: time.Now()},
		"kambarro/xkit-panel:5": {rels: rels, ts: time.Now()},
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

// stubPanelUpdateInspect — fake verified build-info: совпадает с выбранным
// tag/channel, чтобы panelUpdateFetch перешёл в ready без exec --build-info на
// fake-бинаре (InspectBuild бы упал на 64-байтном ELF). Возвращает Protocol=1.
func stubPanelUpdateInspect(t *testing.T) {
	t.Helper()
	prev := panelUpdateInspect
	t.Cleanup(func() { panelUpdateInspect = prev })
	panelUpdateInspect = func(_, tag, channel string) (panelupdate.BuildInfo, error) {
		return panelupdate.BuildInfo{Version: strings.TrimPrefix(tag, "v"), Channel: channel, Protocol: 1}, nil
	}
}

// stubLegacyInProcessSeams — подменяет старые in-process install/restart/backup/
// spawn seams счётчиками. Новый handler НЕ вызывает их (install идёт через
// panelUpdateJobStart); тесты подтверждают 0 вызовов (контракт: независимый job).
// Заодно предотвращает реальный Backup/SpawnWatchdog (бил бы по /usr/local/bin).
func stubLegacyInProcessSeams(t *testing.T) (install, restart, backup, spawn *int32) {
	t.Helper()
	var i, r, b, sp int32
	pi, pr := panelUpdateInstall, panelUpdateRestart
	pb, ps := panelupdate.Backup, panelupdate.SpawnWatchdog
	t.Cleanup(func() {
		panelUpdateInstall, panelUpdateRestart = pi, pr
		panelupdate.Backup, panelupdate.SpawnWatchdog = pb, ps
	})
	panelUpdateInstall = func(string) error { atomic.AddInt32(&i, 1); return nil }
	panelUpdateRestart = func() { atomic.AddInt32(&r, 1) }
	panelupdate.Backup = func(string, string) error { atomic.AddInt32(&b, 1); return nil }
	panelupdate.SpawnWatchdog = func(panelupdate.WatchdogOpts) error { atomic.AddInt32(&sp, 1); return nil }
	return &i, &r, &b, &sp
}

// reachPanelUpdateReady — загружает verified бинарь (download+inspect stubs) и
// ждёт ready. Install handler требует status==ready И SHA256 != "" перед
// panelUpdateJobStart; SHA256 заполняется в fetch через panelupdate.FileDigest.
func reachPanelUpdateReady(t *testing.T, srv *Server) {
	t.Helper()
	oldDownload := panelUpdateDownload
	t.Cleanup(func() { panelUpdateDownload = oldDownload })
	panelUpdateDownload = func(_, _, p string) error { return os.WriteFile(p, fakePanelELF(), 0o600) }
	stubPanelUpdateInspect(t)
	srv.panelUpdateApply(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/system/panel-update", nil))
	waitPanelUpdateStatus(t, srv, "ready")
}

// TestPanelUpdateAsyncStages — download→ready(verified metadata/hash)→install
// через независимый jobStart. Контракт: jobStart получает pinned tag/channel/hash,
// вызывается ровно 1 раз; дубль install → 409; старые in-process seams не вызваны.
func TestPanelUpdateAsyncStages(t *testing.T) {
	seedPanelUpdateRelease(t)
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")

	// download: пишет fake ELF (x86_64), синхронизация start/release.
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	finishDownload := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(finishDownload)

	oldDownload := panelUpdateDownload
	t.Cleanup(func() { panelUpdateDownload = oldDownload })
	panelUpdateDownload = func(_, _, path string) error {
		if err := os.WriteFile(path, fakePanelELF(), 0600); err != nil {
			return err
		}
		close(started)
		<-release
		return nil
	}

	// panelUpdateInspect — иначе InspectBuild exec'ит fake ELF → fetch не достигает ready.
	stubPanelUpdateInspect(t)
	// Старые in-process seams — handler не вызывает; считаем и подтверждаем 0.
	installCalls, restartCalls, backupCalls, spawnCalls := stubLegacyInProcessSeams(t)

	// panelUpdateJobStart — единственный install-путь. Захватываем переданный state.
	var jobState panelUpdateState
	var jobCalls int32
	oldJobStart := panelUpdateJobStart
	t.Cleanup(func() { panelUpdateJobStart = oldJobStart })
	panelUpdateJobStart = func(_ *Server, st panelUpdateState) (string, error) {
		atomic.AddInt32(&jobCalls, 1)
		jobState = st
		return "job-async-001", nil
	}

	// POST — немедленный ответ downloading (фон. fetch не блокирует handler).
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

	// Повторный start — идемпотентен (уже downloading).
	rec = httptest.NewRecorder()
	srv.panelUpdateApply(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update", nil))
	if got := panelUpdateResponse(t, rec); got["status"] != "downloading" {
		t.Fatalf("повторный start не идемпотентен: %v", got)
	}
	finishDownload()
	waitPanelUpdateStatus(t, srv, "ready")

	// ready: проверенный бинарь сохранён, metadata + hash заполнены.
	srv.panelUpdateMu.Lock()
	binPath := srv.panelUpdate.BinPath
	sha := srv.panelUpdate.SHA256
	srv.panelUpdateMu.Unlock()
	if binPath == "" || sha == "" {
		t.Fatalf("ready без verified binPath/hash: bin=%q sha=%q", binPath, sha)
	}
	if _, err := os.Stat(binPath); err != nil {
		t.Fatalf("проверенный бинарь не сохранён: %v", err)
	}

	// install — через jobStart, получает pinned tag/channel/hash.
	rec = httptest.NewRecorder()
	srv.panelUpdateInstall(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update/install", nil))
	got = panelUpdateResponse(t, rec)
	if rec.Code != http.StatusOK || got["ok"] != true || got["version"] != "9.9.9" || got["job_id"] != "job-async-001" {
		t.Fatalf("install: code=%d body=%v", rec.Code, got)
	}
	waitPanelUpdateStatus(t, srv, "installing")
	if jobState.Version != "9.9.9" || jobState.Channel != "main" || jobState.SHA256 != sha || jobState.BinPath == "" {
		t.Fatalf("jobStart получил неполные pinned metadata: %+v", jobState)
	}
	if atomic.LoadInt32(&jobCalls) != 1 {
		t.Fatalf("jobStart calls=%d, want 1", jobCalls)
	}

	// Дубль install — ровно один job (status уже installing → 409, jobStart не вызван снова).
	rec = httptest.NewRecorder()
	srv.panelUpdateInstall(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update/install", nil))
	if rec.Code != http.StatusConflict || atomic.LoadInt32(&jobCalls) != 1 {
		t.Fatalf("дубль install: code=%d jobCalls=%d", rec.Code, jobCalls)
	}

	// Контракт: handler НЕ вызывает старые in-process seams — install идёт через job.
	if atomic.LoadInt32(installCalls) != 0 || atomic.LoadInt32(restartCalls) != 0 ||
		atomic.LoadInt32(backupCalls) != 0 || atomic.LoadInt32(spawnCalls) != 0 {
		t.Fatalf("in-process seams вызваны: install=%d restart=%d backup=%d spawn=%d",
			atomic.LoadInt32(installCalls), atomic.LoadInt32(restartCalls),
			atomic.LoadInt32(backupCalls), atomic.LoadInt32(spawnCalls))
	}
}

// TestPanelUpdateDownloadErrorAndRetry — download error → status error; retry с
// verified inspect → ready (metadata/hash проверены, не небезопасная установка).
func TestPanelUpdateDownloadErrorAndRetry(t *testing.T) {
	seedPanelUpdateRelease(t)
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	stubPanelUpdateInspect(t)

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

	// Retry: download OK + inspect stub → ready (verified metadata/hash).
	panelUpdateDownload = func(_, _, path string) error { return os.WriteFile(path, fakePanelELF(), 0600) }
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
