package restore

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestRestoreEmptyArchiveDoesNotResumeCleanWizard(t *testing.T) {
	dir := t.TempDir()
	deps, _, _ := makeDeps(t, dir)
	seedPanelDB(t, deps.DBPath, "current", "current-session", 1)
	archived := filepath.Join(dir, "archive.db")
	seedPanelDB(t, archived, "archived", "archive-session", 0)
	db, err := store.Open(archived)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"wizard_done": "0", "wizard_progress": `{"step":"owner"}`, "setup_protocols": "reality"} {
		if err := db.SetSetting(k, v); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	data, err := os.ReadFile(archived)
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(buildStdArchive(t, deps, data, true), deps); err != nil {
		t.Fatal(err)
	}
	if clientCount(t, deps.DBPath) != 0 || adminHash(t, deps.DBPath) != "current" || sessionCount(t, deps.DBPath) != 0 {
		t.Fatal("unexpected clients, credentials or sessions")
	}
	restored, err := store.Open(deps.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	var n int
	if err := restored.DB().QueryRow(`SELECT COUNT(*) FROM admins`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("admins=%d err=%v", n, err)
	}
	for k, want := range map[string]string{"wizard_done": "1", "wizard_progress": "", "setup_protocols": "reality"} {
		if restored.GetSetting(k, "") != want {
			t.Errorf("unexpected %s after restore", k)
		}
	}
}
