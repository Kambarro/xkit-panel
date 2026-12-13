package api

// panel_update_job_contract_test.go — обязательные unit-проверки контракта
// независимого install job (новый runtime 2026-12-12). Install идёт ТОЛЬКО через
// panelUpdateJobStart(s,state) -> job_id; handler НЕ вызывает in-process
// panelUpdateInstall/Backup/SpawnWatchdog. Швы: panelUpdateInspect(path,tag,
// channel)(BuildInfo,error), panelUpdateJobStart(*Server,panelUpdateState)
// (string,error); cleanup восстанавливает globals.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// isolateRestoreLock — направляет restore lock в temp (XKIT_DB), чтобы
// panelUpdateInstall не зависел от /var/lib/xkit-panel на стенде.
func isolateRestoreLock(t *testing.T) {
	t.Helper()
	t.Setenv("XKIT_DB", filepath.Join(t.TempDir(), "panel.db"))
}

// TestPanelUpdateJobStartOnlyAfterVerifiedMetadataAndHash — panelUpdateJobStart
// вызывается ТОЛЬКО при status==ready И непустом SHA256 (verified metadata+hash).
// Иначе 409, job не стартует (небезопасная установка без verified hash запрещена).
func TestPanelUpdateJobStartOnlyAfterVerifiedMetadataAndHash(t *testing.T) {
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	isolateRestoreLock(t)

	var jobCalls int32
	oldJobStart := panelUpdateJobStart
	t.Cleanup(func() { panelUpdateJobStart = oldJobStart })
	panelUpdateJobStart = func(*Server, panelUpdateState) (string, error) {
		atomic.AddInt32(&jobCalls, 1)
		return "job-never", nil
	}
	installCalls, restartCalls, backupCalls, spawnCalls := stubLegacyInProcessSeams(t)

	install := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		srv.panelUpdateInstall(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update/install", nil))
		return rec
	}

	// (A) status != ready → 409, job не стартует.
	srv.panelUpdateMu.Lock()
	srv.panelUpdate = panelUpdateState{Status: "downloading", Version: "2.0.0", SHA256: "abc"}
	srv.panelUpdateMu.Unlock()
	if rec := install(); rec.Code != http.StatusConflict {
		t.Fatalf("(A) not-ready: code=%d want 409 body=%s", rec.Code, rec.Body.String())
	}

	// (B) ready, но SHA256 пуст → 409, job не стартует (нет verified hash).
	srv.panelUpdateMu.Lock()
	srv.panelUpdate = panelUpdateState{Status: "ready", Version: "2.0.0", Channel: "main", SHA256: ""}
	srv.panelUpdateMu.Unlock()
	if rec := install(); rec.Code != http.StatusConflict {
		t.Fatalf("(B) empty-hash: code=%d want 409 body=%s", rec.Code, rec.Body.String())
	}

	if atomic.LoadInt32(&jobCalls) != 0 {
		t.Fatalf("jobStart вызван %d раз до verified metadata/hash (должен 0)", jobCalls)
	}

	// (C) control: ready + SHA256 → job стартует ровно 1 (verified → install разрешён).
	srv.panelUpdateMu.Lock()
	srv.panelUpdate = panelUpdateState{Status: "ready", Version: "2.0.0", Channel: "main", SHA256: "deadbeef", BinPath: "/tmp/xkit-nonexistent"}
	srv.panelUpdateMu.Unlock()
	if rec := install(); rec.Code != http.StatusOK {
		t.Fatalf("(C) verified: code=%d want 200 body=%s", rec.Code, rec.Body.String())
	}
	if atomic.LoadInt32(&jobCalls) != 1 {
		t.Fatalf("(C) jobStart calls=%d, want 1 после verified ready+hash", jobCalls)
	}
	// legacy in-process seams не вызваны ни в одном пути.
	if atomic.LoadInt32(installCalls) != 0 || atomic.LoadInt32(restartCalls) != 0 ||
		atomic.LoadInt32(backupCalls) != 0 || atomic.LoadInt32(spawnCalls) != 0 {
		t.Fatalf("legacy seams: install=%d restart=%d backup=%d spawn=%d",
			atomic.LoadInt32(installCalls), atomic.LoadInt32(restartCalls),
			atomic.LoadInt32(backupCalls), atomic.LoadInt32(spawnCalls))
	}
}

// TestPanelUpdateJobReceivesPinnedTagChannelHash — panelUpdateJobStart получает
// state с pinned tag/channel/hash из verified ready (те, что fetch проверил).
func TestPanelUpdateJobReceivesPinnedTagChannelHash(t *testing.T) {
	seedPanelUpdateRelease(t)
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	isolateRestoreLock(t)
	reachPanelUpdateReady(t, srv)

	// Снимаем verified state до install.
	srv.panelUpdateMu.Lock()
	wantTag := srv.panelUpdate.Version
	wantChannel := srv.panelUpdate.Channel
	wantSHA := srv.panelUpdate.SHA256
	wantBin := srv.panelUpdate.BinPath
	srv.panelUpdateMu.Unlock()
	if wantTag == "" || wantChannel == "" || wantSHA == "" || wantBin == "" {
		t.Fatalf("ready без полных pinned полей: tag=%q ch=%q sha=%q bin=%q",
			wantTag, wantChannel, wantSHA, wantBin)
	}

	var got panelUpdateState
	var jobCalls int32
	oldJobStart := panelUpdateJobStart
	t.Cleanup(func() { panelUpdateJobStart = oldJobStart })
	panelUpdateJobStart = func(_ *Server, st panelUpdateState) (string, error) {
		atomic.AddInt32(&jobCalls, 1)
		got = st
		return "job-pin-001", nil
	}

	rec := httptest.NewRecorder()
	srv.panelUpdateInstall(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update/install", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("install code=%d body=%s", rec.Code, rec.Body.String())
	}
	if atomic.LoadInt32(&jobCalls) != 1 {
		t.Fatalf("jobStart calls=%d, want 1", jobCalls)
	}
	// jobStart получил ровно pinned tag/channel/hash/bin — совпадают с ready.
	if got.Version != wantTag || got.Channel != wantChannel || got.SHA256 != wantSHA || got.BinPath != wantBin {
		t.Fatalf("jobStart state не pinned: got %+v, want tag=%q ch=%q sha=%q bin=%q",
			got, wantTag, wantChannel, wantSHA, wantBin)
	}
	if got.Tag != wantTag {
		t.Fatalf("state.Tag=%q want %q (pinned tag)", got.Tag, wantTag)
	}
	// cleanup temp бинарь.
	if wantBin != "" {
		os.Remove(wantBin)
		os.Remove(filepath.Dir(wantBin))
	}
}

// TestPanelUpdateJobLaunchErrorReturnsHTTP500NoInProcessInstall — ошибка запуска
// jobStart → HTTP 500 + status error; in-process install/backup/watchdog НЕ
// вызваны (handler не устанавливает в процессе — установку делает worker).
func TestPanelUpdateJobLaunchErrorReturnsHTTP500NoInProcessInstall(t *testing.T) {
	seedPanelUpdateRelease(t)
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	isolateRestoreLock(t)
	reachPanelUpdateReady(t, srv)

	installCalls, restartCalls, backupCalls, spawnCalls := stubLegacyInProcessSeams(t)
	oldJobStart := panelUpdateJobStart
	t.Cleanup(func() { panelUpdateJobStart = oldJobStart })
	panelUpdateJobStart = func(*Server, panelUpdateState) (string, error) {
		return "", fmt.Errorf("launcher unavailable")
	}

	rec := httptest.NewRecorder()
	srv.panelUpdateInstall(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update/install", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("launch error: code=%d want 500 body=%s", rec.Code, rec.Body.String())
	}
	srv.panelUpdateMu.Lock()
	status := srv.panelUpdate.Status
	srv.panelUpdateMu.Unlock()
	if status != "error" {
		t.Fatalf("status=%q want error after launch failure", status)
	}
	if atomic.LoadInt32(installCalls) != 0 || atomic.LoadInt32(restartCalls) != 0 ||
		atomic.LoadInt32(backupCalls) != 0 || atomic.LoadInt32(spawnCalls) != 0 {
		t.Fatalf("in-process seams вызваны при launch error: install=%d restart=%d backup=%d spawn=%d",
			atomic.LoadInt32(installCalls), atomic.LoadInt32(restartCalls),
			atomic.LoadInt32(backupCalls), atomic.LoadInt32(spawnCalls))
	}
}

// TestPanelUpdateConcurrentInstallExactlyOneJob — два конкурирующих install:
// ровно один стартует job (первый, установивший status=installing), второй → 409.
// Дублирующего install/job быть не может (shared durable gate через panelUpdateMu
// + RestoreLockHeld).
func TestPanelUpdateConcurrentInstallExactlyOneJob(t *testing.T) {
	seedPanelUpdateRelease(t)
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	isolateRestoreLock(t)
	reachPanelUpdateReady(t, srv)

	installCalls, restartCalls, backupCalls, spawnCalls := stubLegacyInProcessSeams(t)

	var jobCalls int32
	entered := make(chan struct{})
	release := make(chan struct{})
	once := sync.Once{}
	oldJobStart := panelUpdateJobStart
	t.Cleanup(func() { panelUpdateJobStart = oldJobStart })
	panelUpdateJobStart = func(*Server, panelUpdateState) (string, error) {
		once.Do(func() { close(entered) }) // signal: status уже installing
		<-release                          // блок — конкурент успевает увидеть installing
		atomic.AddInt32(&jobCalls, 1)
		return "job-concurrent-001", nil
	}

	callInstall := func() (int, string) {
		rec := httptest.NewRecorder()
		srv.panelUpdateInstall(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update/install", nil))
		return rec.Code, rec.Body.String()
	}

	var g1Code int
	var g1Body string
	g1Done := make(chan struct{})
	go func() {
		g1Code, g1Body = callInstall()
		close(g1Done)
	}()

	// Ждём пока G1 войдёт в jobStart (status уже = installing) перед стартом G2.
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("G1 не вошёл в jobStart")
	}

	// G2 видит installing → 409, job не стартует.
	g2Code, g2Body := callInstall()
	if g2Code != http.StatusConflict {
		t.Fatalf("G2: code=%d want 409 body=%s", g2Code, g2Body)
	}

	close(release)
	select {
	case <-g1Done:
	case <-time.After(3 * time.Second):
		t.Fatal("G1 не завершился после release")
	}
	if g1Code != http.StatusOK {
		t.Fatalf("G1: code=%d want 200 body=%s", g1Code, g1Body)
	}
	if atomic.LoadInt32(&jobCalls) != 1 {
		t.Fatalf("concurrent: jobStart calls=%d, want exactly 1", jobCalls)
	}
	if atomic.LoadInt32(installCalls) != 0 || atomic.LoadInt32(restartCalls) != 0 ||
		atomic.LoadInt32(backupCalls) != 0 || atomic.LoadInt32(spawnCalls) != 0 {
		t.Fatalf("concurrent: legacy seams install=%d restart=%d backup=%d spawn=%d",
			atomic.LoadInt32(installCalls), atomic.LoadInt32(restartCalls),
			atomic.LoadInt32(backupCalls), atomic.LoadInt32(spawnCalls))
	}
}
