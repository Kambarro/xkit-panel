package restore

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

func TestCheckpointRestoreRejectsAmbiguousPathBeforeLock(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, path := range []string{"file:panel.db", "panel.db?x=1"} {
		deps, fake, status := makeDeps(t, t.TempDir())
		deps.DBPath = path
		err := Apply("missing.tar.gz", deps)
		if err == nil || !strings.Contains(err.Error(), "некорректный путь к БД") || len(status.States) != 0 || len(fake.Stopped) != 0 {
			t.Errorf("%q: restore started before path check: %v", path, err)
		}
		if _, err := os.Stat(path + ".restore.lock"); !os.IsNotExist(err) {
			t.Errorf("%q: unexpected lock: %v", path, err)
		}
	}
}

func TestCheckpointRestoreRelativePath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	deps, _, _ := makeDeps(t, dir)
	deps.DBPath = "./panel.db"
	seedPanelDB(t, deps.DBPath, "HASH", "", 0)
	data, err := os.ReadFile(deps.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := Apply(buildStdArchive(t, deps, data, false), deps); err != nil {
		t.Fatal(err)
	}
}

func TestCheckpointArchiveBeforeStop(t *testing.T) {
	old := panelupdate.CurrentBuild()
	t.Cleanup(func() { panelupdate.SetCurrentBuild(old) })
	panelupdate.SetCurrentBuild(panelupdate.BuildInfo{Version: "2.1.1-dev.1", Channel: "dev"})
	for _, missing := range []string{"archive", "current", "none"} {
		t.Run(missing, func(t *testing.T) {
			deps, fake, _ := makeDeps(t, t.TempDir())
			archive := filepath.Join(t.TempDir(), "archive.db")
			for name, path := range map[string]string{"current": deps.DBPath, "archive": archive} {
				seedPanelDB(t, path, "HASH", "", 0)
				if name != missing {
					st, e := panelupdate.OpenPanelStore(path, "2.1.0")
					if e != nil {
						t.Fatal(e)
					}
					if e = st.Close(); e != nil {
						t.Fatal(e)
					}
				}
			}
			data, e := os.ReadFile(archive)
			if e != nil {
				t.Fatal(e)
			}
			e = Apply(buildStdArchive(t, deps, data, false), deps)
			if missing == "none" {
				if e != nil {
					t.Fatal(e)
				}
				return
			}
			if e == nil || !strings.Contains(e.Error(), "MAIN 2.1.0") || len(fake.Stopped) != 0 {
				t.Fatalf("missing %s: err=%v stopped=%v", missing, e, fake.Stopped)
			}
		})
	}
}