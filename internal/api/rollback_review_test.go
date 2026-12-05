package api

// Reviewer regression tests для RB-01…RB-07 авто-отката самообновления.
// Интегрированы в normal suite безопасно: без /var/lib, без systemd,
// без системных restart. Все paths/marker через Server.SetRollbackPaths
// или panelupdate.WatchdogOpts с temp-директориями.
//
// Исходник: reports/2026-12-04-followup-review/rollback-review/reviewer_test.go.txt
// Адаптации (без ослабления assertions):
//   - panelupdate.RestartService сигнатура func(string)error (RB-04)
//   - TestReviewRollbackResultSurvivesPublish: Server.SetRollbackPaths с temp
//   - TestReviewRollbackMarkerExistsBeforeRestart: switchingHealthServer (RB-04 readiness)
//   - TestReviewRollbackProductionHealthRoute: mux включает LocalHealthHandler (RB-01)

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

// TestReviewRollbackProductionHealthRoute — RB-01: здоровая панель проходит
// health watchdog через production mux/prefix/auth. Непрефиксный /api/health
// отдаёт JSON (через LocalHealthHandler), а не HTML decoy.
func TestReviewRollbackProductionHealthRoute(t *testing.T) {
	s, _ := newAPITestServer(t)
	prefix := "/synthetic-secret"
	inner := http.StripPrefix(prefix, s.Router())
	mux := http.NewServeMux()
	mux.Handle(prefix+"/api/", s.APIKeyAuth(s.auth.Require(prefix+"/login", inner), inner))
	// RB-01: локальный health вне префикса (как в production main.go)
	mux.Handle(panelupdate.PanelHealthPath(), s.LocalHealthHandler())
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<!doctype html><title>decoy</title>")
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// watchdog route не изменился — суффикс /api/health
	path := "/api/health"
	if !strings.HasSuffix(panelupdate.PanelHealthURL, path) {
		t.Fatal("watchdog route changed")
	}
	// здоровая панель проходит health-check через production watchdog URL
	if err := panelupdate.CheckPanelHealth(ts.URL+path, s.version, time.Second); err != nil {
		t.Fatalf("HEALTHY panel rejected by production watchdog URL: %v", err)
	}
}

// TestReviewRollbackBackupFailureBlocksInstall — RB-02: ошибка backup при
// включённой защите прерывает install; никакого HTTP 200 и restart.
func TestReviewRollbackBackupFailureBlocksInstall(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "1.0.0", "test.local")
	src := filepath.Join(t.TempDir(), "new")
	if err := os.WriteFile(src, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.panelUpdate = panelUpdateState{Status: "ready", Version: "9.9.9", BinPath: src}
	ob, oi, osw, orr := panelupdate.Backup, panelUpdateInstall, panelupdate.SpawnWatchdog, panelUpdateRestart
	defer func() { panelupdate.Backup, panelUpdateInstall, panelupdate.SpawnWatchdog, panelUpdateRestart = ob, oi, osw, orr }()
	installs := 0
	restarted := make(chan struct{}, 1)
	panelupdate.Backup = func(string, string) error { return fmt.Errorf("synthetic backup denied") }
	panelUpdateInstall = func(string) error { installs++; return nil }
	panelupdate.SpawnWatchdog = func(panelupdate.WatchdogOpts) error { t.Error("watchdog without backup"); return nil }
	panelUpdateRestart = func() { restarted <- struct{}{} }
	rec := httptest.NewRecorder()
	s.panelUpdateInstall(rec, httptest.NewRequest("POST", "/api/system/panel-update/install", nil))
	if rec.Code == 200 {
		select {
		case <-restarted:
		case <-time.After(2 * time.Second):
			t.Fatal("restart goroutine did not finish")
		}
	}
	if rec.Code < 400 || installs != 0 {
		t.Fatalf("UNSAFE: backup failed but HTTP=%d installCalls=%d", rec.Code, installs)
	}
}

// TestReviewRollbackSpawnFailureNotSuccess — RB-03: ошибка spawn watchdog
// прерывает update; HTTP < 400 и restart не вызывается.
func TestReviewRollbackSpawnFailureNotSuccess(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "1.0.0", "test.local")
	src := filepath.Join(t.TempDir(), "new")
	if err := os.WriteFile(src, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.panelUpdate = panelUpdateState{Status: "ready", Version: "9.9.9", BinPath: src}
	ob, oi, osw, orr := panelupdate.Backup, panelUpdateInstall, panelupdate.SpawnWatchdog, panelUpdateRestart
	defer func() { panelupdate.Backup, panelUpdateInstall, panelupdate.SpawnWatchdog, panelUpdateRestart = ob, oi, osw, orr }()
	restarted := make(chan struct{}, 1)
	panelupdate.Backup = func(string, string) error { return nil }
	panelUpdateInstall = func(string) error { return nil }
	panelupdate.SpawnWatchdog = func(panelupdate.WatchdogOpts) error { return fmt.Errorf("synthetic watchdog failure") }
	panelUpdateRestart = func() { restarted <- struct{}{} }
	rec := httptest.NewRecorder()
	s.panelUpdateInstall(rec, httptest.NewRequest("POST", "/api/system/panel-update/install", nil))
	if rec.Code == 200 {
		select {
		case <-restarted:
		case <-time.After(2 * time.Second):
			t.Fatal("restart goroutine did not finish")
		}
	}
	if rec.Code < 400 {
		t.Fatalf("UNSAFE: watchdog spawn failed but HTTP=%d and restart was invoked", rec.Code)
	}
}

// TestReviewRollbackLauncherAcknowledgesFailure — RB-03: fake systemd-run
// exit 23 → spawnRollbackWatchdog должен вернуть ошибку (не nil от c.Start).
func TestReviewRollbackLauncherAcknowledgesFailure(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "systemd-run"), []byte("#!/bin/sh\nexit 23\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", d)
	// Only the fake launcher runs. It exits without executing the panel path.
	if err := panelupdate.SpawnRollbackWatchdog(panelupdate.WatchdogOpts{TimeoutSec: 1}); err == nil {
		time.Sleep(50 * time.Millisecond)
		t.Fatal("FALSE launch acknowledgement: fake systemd-run exits23, spawn returned nil (only c.Start is checked)")
	}
}

// TestReviewRollbackMarkerExistsBeforeRestart — RB-05: маркер пишется ДО restart,
// стартующий процесс видит его. RB-04: post-restart readiness проверяется.
func TestReviewRollbackMarkerExistsBeforeRestart(t *testing.T) {
	d := t.TempDir()
	mp := filepath.Join(d, "marker.json")
	rp := filepath.Join(d, "result.json")
	restore, restart := panelupdate.Restore, panelupdate.RestartService
	defer func() { panelupdate.Restore, panelupdate.RestartService = restore, restart }()
	panelupdate.Restore = func(string, string) error { return nil }
	present := false
	// RB-04: restart возвращает error
	panelupdate.RestartService = func(string) error {
		_, err := panelupdate.ReadRollbackMarker(mp)
		present = err == nil
		return nil
	}
	// switching: первый вызов "bad" → откат, второй "ok" → readiness проходит
	health := switchingHealthServer(t, "bad", "9.9.9", "ok", "9.9.9")
	rc := panelupdate.RunRollbackWatchdog(panelupdate.WatchdogOpts{
		TimeoutSec: 1, HealthURL: health, WantVersion: "9.9.9",
		MarkerPath: mp, ResultPath: rp,
	})
	if rc != 0 {
		t.Fatal(rc)
	}
	if !present {
		t.Fatal("MISSING rollback marker when recovered panel starts: watchdog writes it only AFTER restart returns")
	}
}

// TestReviewRollbackRestartFailureNotSuccess — RB-04: fake systemctl exit 23
// → watchdog exit ≠ 0 (не успех после restore без подтверждения).
func TestReviewRollbackRestartFailureNotSuccess(t *testing.T) {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "systemctl"), []byte("#!/bin/sh\nexit 23\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", d)
	restore := panelupdate.Restore
	defer func() { panelupdate.Restore = restore }()
	panelupdate.Restore = func(string, string) error { return nil }
	rc := panelupdate.RunRollbackWatchdog(panelupdate.WatchdogOpts{
		TimeoutSec: 1, HealthURL: stubHealthServer(t, "bad", "9.9.9"),
		WantVersion: "9.9.9", MarkerPath: filepath.Join(d, "marker.json"),
		ResultPath: filepath.Join(d, "result.json"),
	})
	if rc == 0 {
		t.Fatal("FALSE success exit0 after synthetic systemctl restart exit23; recovered health never checked")
	}
}

// TestReviewRollbackDefaultToggleMatchesBackend — RB-07: missing → ON для
// backend и UI одинаково. GET возвращает "1" (не ""), UI checked=true.
func TestReviewRollbackDefaultToggleMatchesBackend(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "1.0.0", "test.local")
	enabled, _ := s.rollbackSettings()
	w := httptest.NewRecorder()
	s.getSettings(w, httptest.NewRequest("GET", "/api/settings?key=auto_rollback_enabled", nil))
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	v := body["value"]
	uiChecked := !(v == "0" || v == "off" || v == "") // exact current JS condition
	if enabled != uiChecked {
		t.Fatalf("DEFAULT MISMATCH: backend enabled=%v UI checked=%v GET value=%q", enabled, uiChecked, v)
	}
}

// TestReviewRollbackResultSurvivesPublish — RB-06: после PublishPendingRollback
// результат не теряется; panelUpdateResult отдаёт rolled_back, не applied.
func TestReviewRollbackResultSurvivesPublish(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "1.0.0", "test.local")
	// БЕЗОПАСНОСТЬ: temp paths вместо /var/lib/xkit-panel
	d := t.TempDir()
	mp := filepath.Join(d, "update-rollback.json")
	rp := filepath.Join(d, "update-result.json")
	s.SetRollbackPaths(mp, rp)
	if err := panelupdate.WriteRollbackMarker(mp, panelupdate.RollbackMarker{To: "9.9.9", Restored: true, Reason: "synthetic health failure"}); err != nil {
		t.Fatal(err)
	}
	s.PublishPendingRollback()
	w := httptest.NewRecorder()
	s.panelUpdateResult(w, httptest.NewRequest("GET", "/api/system/panel-update/result", nil))
	var b map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	if b["status"] != "rolled_back" {
		t.Fatalf("LOST rollback result after startup publishing: status=%v", b["status"])
	}
}

// guard against unused import drift
var _ = atomic.AddInt32
