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

func TestCheckpointCheckDB(t *testing.T) {
	if args := flag.Args(); len(args) == 3 && (args[1] == "--check-db" || args[1] == "--db") {
		Version = args[0]
		os.Args = append(os.Args[:1], args[1:]...)
		main()
		return
	}
	path := filepath.Join(t.TempDir(), "panel.db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	check := func(version, option, wantError string) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestCheckpointCheckDB$", "--", version, option, path)
		out, err := cmd.CombinedOutput()
		if (err == nil) != (wantError == "") || !strings.Contains(string(out), wantError) {
			t.Fatalf("%s %s: want %q, got %v: %s", version, option, wantError, err, out)
		}
	}
	check("2.1.0-dev.1", "--check-db", "")
	check("2.1.0", "--check-db", "")
	check("2.1.1-dev.1", "--check-db", "2.1.0")
	// При регрессии остановимся на миграции, не дойдя до запуска служб.
	if _, err := st.DB().Exec(`DROP TABLE events; CREATE TABLE events (id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	check("2.1.1", "--db", "MAIN 2.1.0")
	if _, err := st.DB().Exec(`DROP TABLE events`); err != nil {
		t.Fatal(err)
	}
	mainStore, err := panelupdate.OpenPanelStore(path, "2.1.0")
	if err != nil {
		t.Fatal(err)
	}
	defer mainStore.Close()
	check("2.1.1-dev.1", "--check-db", "")
	if _, err := st.DB().Exec(`CREATE TABLE unknown_table (id INTEGER)`); err != nil {
		t.Fatal(err)
	}
	check("2.1.1-dev.1", "--check-db", "unknown_table")
}