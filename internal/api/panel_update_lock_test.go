package api

// Тесты durable job lock (shared с restore gate) и dev backup (stable baseline).

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
)

// TestPanelUpdateInstallRejectsWhenRestoreLockHeld — durable lock на
// restoreDBPath()+".restore.lock" совместно с restore. Если hold → 409.
func TestPanelUpdateInstallRejectsWhenRestoreLockHeld(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "panel.db")
	t.Setenv("XKIT_DB", dbPath)

	// Держим lock (имитация core restore job)
	lockPath := dbPath + ".restore.lock"
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer lf.Close()
	if err := syscall.Flock(int(lf.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	defer syscall.Flock(int(lf.Fd()), syscall.LOCK_UN)

	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	srv.panelUpdateMu.Lock()
	srv.panelUpdate = panelUpdateState{Status: "ready", Version: "2.0.0", BinPath: filepath.Join(tmp, "staged")}
	srv.panelUpdateMu.Unlock()
	os.WriteFile(filepath.Join(tmp, "staged"), fakePanelELF(), 0755)

	// stubs чтобы lock-check был единственной причиной отказа
	prevBackup, prevInstall, prevSpawn := panelupdate.Backup, panelUpdateInstall, panelupdate.SpawnWatchdog
	defer func() { panelupdate.Backup, panelUpdateInstall, panelupdate.SpawnWatchdog = prevBackup, prevInstall, prevSpawn }()
	panelupdate.Backup = func(string, string) error { return nil }
	panelUpdateInstall = func(string) error { return nil }
	panelupdate.SpawnWatchdog = func(panelupdate.WatchdogOpts) error { return nil }

	rec := httptest.NewRecorder()
	srv.panelUpdateInstall(rec, httptest.NewRequest(http.MethodPost, "/api/system/panel-update/install", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when restore lock held, got %d: %s", rec.Code, rec.Body.String())
	}
}

// TestDevBackupCreatesStableBaseline — при входе в dev channel создаётся
// stable baseline: binary copy + DB snapshot + minimal config.
func TestDevBackupCreatesStableBaseline(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "panel.db")
	t.Setenv("XKIT_DB", dbPath)

	// Создаём реальную SQLite DB по dbPath
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	// Создаём fake stable binary
	binPath := filepath.Join(tmp, "xkit-panel")
	os.WriteFile(binPath, fakePanelELF(), 0755)

	baselineDir := filepath.Join(tmp, "stable-baseline")

	err = prepareDevBackup(binPath, dbPath, baselineDir, "127.0.0.1:8080")
	if err != nil {
		t.Fatalf("prepareDevBackup: %v", err)
	}

	// Проверяем компоненты baseline: sealed snapshot + manifest с hash'ами
	// (не config.env — runtime captures real configuration через RecoveryConfig.Files
	// в независимом worker; prepareDevBackup пишет snapshot/manifest).
	binCopy := filepath.Join(baselineDir, "xkit-panel")
	if data, err := os.ReadFile(binCopy); err != nil || len(data) != 64 {
		t.Fatalf("binary copy missing or wrong size: %v len=%d", err, len(data))
	}
	snapshotPath := filepath.Join(baselineDir, "panel.db.snapshot")
	if _, err := os.Stat(snapshotPath); err != nil {
		t.Fatalf("DB snapshot missing: %v", err)
	}
	// VerifySnapshot: manifest protocol=1 + hash'ы binary/DB + integrity_check.
	manifest, err := panelupdate.VerifySnapshot(baselineDir)
	if err != nil {
		t.Fatalf("VerifySnapshot: %v", err)
	}
	if manifest.Build.Channel != "main" {
		t.Fatalf("baseline build channel=%q, want main", manifest.Build.Channel)
	}
	binSum, err := panelupdate.FileDigest(binCopy)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Binary.SHA256 != binSum {
		t.Fatalf("baseline binary hash mismatch: manifest=%s actual=%s", manifest.Binary.SHA256, binSum)
	}
	dbSum, err := panelupdate.FileDigest(snapshotPath)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.DB.SHA256 != dbSum {
		t.Fatalf("baseline DB hash mismatch: manifest=%s actual=%s", manifest.DB.SHA256, dbSum)
	}
}

// TestDevBackupNotOverwrittenOnDevToDev — повторный вход в dev НЕ перезаписывает
// stable baseline (dev→dev updates не должны уничтожить recovery point).
func TestDevBackupNotOverwrittenOnDevToDev(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "panel.db")
	t.Setenv("XKIT_DB", dbPath)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	binPath := filepath.Join(tmp, "xkit-panel")
	os.WriteFile(binPath, fakePanelELF(), 0755)
	baselineDir := filepath.Join(tmp, "stable-baseline")

	// First dev entry — creates baseline
	if err := prepareDevBackup(binPath, dbPath, baselineDir, "127.0.0.1:8080"); err != nil {
		t.Fatal(err)
	}
	binCopy := filepath.Join(baselineDir, "xkit-panel")
	originalData, _ := os.ReadFile(binCopy)

	// Simulate dev→dev: change binary, call again
	os.WriteFile(binPath, []byte("DIFFERENT-DEV-BINARY"), 0755)
	if err := prepareDevBackup(binPath, dbPath, baselineDir, "127.0.0.1:8080"); err != nil {
		t.Fatal(err)
	}

	// Baseline should NOT be overwritten
	currentData, _ := os.ReadFile(binCopy)
	if string(currentData) != string(originalData) {
		t.Fatal("stable baseline must NOT be overwritten on dev→dev update")
	}
}

// TestDevBackupFailsWithoutBinary — нет stable binary → backup error, install запрещён.
func TestDevBackupFailsWithoutBinary(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "panel.db")
	t.Setenv("XKIT_DB", dbPath)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	baselineDir := filepath.Join(tmp, "stable-baseline")

	// No binary at binPath
	err = prepareDevBackup(filepath.Join(tmp, "nonexistent"), dbPath, baselineDir, "127.0.0.1:8080")
	if err == nil {
		t.Fatal("prepareDevBackup must fail when stable binary is missing")
	}
}
