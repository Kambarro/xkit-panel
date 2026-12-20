package main

import (
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestCheckpointRescueAmbiguousPath(t *testing.T) {
	for _, tc := range []struct{ name, raw, checked, actual string }{
		{"uri", "file:panel.db", "file:panel.db", "panel.db"},
		{"query", "panel.db?x=1", "panel.db?x=1", "panel.db"},
		{"symlink", "link/../panel.db", "panel.db", "other/panel.db"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			if err := os.MkdirAll("other/sub", 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("other/sub", "link"); err != nil {
				t.Fatal(err)
			}
			// Только буквальная (либо очищенная) БД прошла MAIN.
			ready, err := panelupdate.OpenPanelStore("ready.db", "2.1.0")
			if err != nil {
				t.Fatal(err)
			}
			if err := ready.Close(); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename("ready.db", tc.checked); err != nil {
				t.Fatal(err)
			}
			st, err := store.Open(tc.actual)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if _, err := st.DB().Exec(`DROP TABLE events`); err != nil {
				t.Fatal(err)
			}
			t.Setenv("XKIT_DB", tc.raw)
			t.Setenv("PATH", t.TempDir())
			for _, cmd := range []*exec.Cmd{
				exec.Command(os.Args[0], "-test.run=^TestCheckpointCheckDB$", "--", "2.1.1-dev.1", "--check-db", tc.raw),
				exec.Command(os.Args[0], "-test.run=^TestCheckpointRescueBeforeMigrations$", "--", "status"),
				exec.Command(os.Args[0], "-test.run=^TestCheckpointRescueBeforeMigrations$", "--", "restore"),
			} {
				out, err := cmd.CombinedOutput()
				if err == nil || !strings.Contains(string(out), "некорректный путь к БД") {
					t.Errorf("%v: ambiguous path not rejected before processing", cmd.Args[3:])
				}
			}
			var n int
			if err := st.DB().QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name='events'`).Scan(&n); err != nil || n != 0 {
				t.Errorf("rescue migrated the other DB: events=%d, err=%v", n, err)
			}
		})
	}
}

func TestCheckpointRescueBeforeMigrations(t *testing.T) {
	if args := flag.Args(); len(args) == 1 {
		Version = "2.1.1-dev.1"
		runRescueCLI(args[0])
		return
	}
	path := filepath.Join(t.TempDir(), "panel.db")
	st, e := store.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	if _, e = st.DB().Exec(`DROP TABLE events`); e != nil {
		t.Fatal(e)
	}
	t.Setenv("XKIT_DB", path)
	t.Setenv("PATH", t.TempDir())
	for _, op := range []string{"status", "admin-url", "reset-password"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCheckpointRescueBeforeMigrations$", "--", op)
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "MAIN 2.1.0") {
			t.Errorf("%s: missing preflight", op)
		}
		var n int
		if e = st.DB().QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name='events'`).Scan(&n); e != nil || n != 0 {
			t.Errorf("%s migrated a blocked database", op)
		}
	}
}