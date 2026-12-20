package panelupdate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestCheckpointDatabasePath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll("other/sub", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("other/sub", "link"); err != nil {
		t.Fatal(err)
	}
	st, err := OpenPanelStore("./panel.db", "2.1.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"panel.db", "./panel.db", "other/../panel.db", filepath.Join(dir, "panel.db")} {
		if err := CheckDatabaseForVersion(path, "2.1.1"); err != nil {
			t.Errorf("%q: %v", path, err)
		}
	}
	for _, path := range []string{"", ":memory:", "file:panel.db", "panel.db?x=1", "link/../panel.db", dir + "/link/../panel.db", "panel.db/"} {
		for _, version := range []string{"2.1.0", "2.1.1"} {
			if err := CheckMigrationPrerequisite(path, version); err == nil {
				t.Errorf("prerequisite accepted %q for %s", path, version)
			}
			if err := CheckDatabaseForVersion(path, version); err == nil {
				t.Errorf("check-db accepted %q for %s", path, version)
			}
			if st, err := OpenPanelStore(path, version); err == nil {
				st.Close()
				t.Errorf("store accepted %q for %s", path, version)
			}
		}
	}
}

func TestCheckpointBeforeMigrations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.db")
	st, err := OpenPanelStore(path, "2.1.0-dev.1")
	if err != nil {
		t.Fatal(err)
	}
	if CheckpointReady(st.DB(), "2.1.0") == nil {
		t.Fatal("DEV confirmed MAIN")
	}
	if _, err := st.DB().Exec(`DROP TABLE events`); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := FileDigest(path)
	if err != nil {
		t.Fatal(err)
	}
	if s, err := OpenPanelStore(path, "2.1.1"); err == nil {
		s.Close()
		t.Error("skipped MAIN")
	} else if !strings.Contains(err.Error(), "2.1.0") {
		t.Fatal(err)
	}
	if after, err := FileDigest(path); err != nil || after != before {
		t.Fatal("rejected start migrated the DB", err)
	}
	st, err = OpenPanelStore(path, "2.1.0")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := CheckpointReady(st.DB(), "2.1.0"); err != nil {
		t.Fatal(err)
	}
	if err := CheckDatabaseForVersion(path, "2.1.1"); err != nil {
		t.Fatal(err)
	}
}

func TestCheckpointFailedMigrationOrWrite(t *testing.T) {
	for name, sql := range map[string]string{
		"migration": `DROP TABLE events; CREATE TABLE events (id INTEGER)`,
		"write": `CREATE TRIGGER reject_marker BEFORE INSERT ON settings
			WHEN NEW.key='panel_update_checkpoint:2.1.0' BEGIN SELECT RAISE(IGNORE); END`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "panel.db")
			st, err := store.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if _, err := st.DB().Exec(sql); err != nil {
				t.Fatal(err)
			}
			if s, err := OpenPanelStore(path, "2.1.0"); err == nil {
				s.Close()
				t.Fatal("ready after failed " + name)
			}
			if CheckpointReady(st.DB(), "2.1.0") == nil {
				t.Fatal("confirmed failed checkpoint")
			}
		})
	}
}

func TestCheckpointFreshRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.db")
	if CheckDatabaseForVersion(path, "2.1.1") == nil {
		t.Fatal("--check-db accepted missing DB")
	}
	for _, v := range []string{"2.1.1-dev.1", "2.1.1-dev.1", "2.1.1"} {
		st, err := OpenPanelStore(path, v)
		if err != nil {
			t.Fatalf("start %s: %v", v, err)
		}
		if err := st.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := CheckDatabaseForVersion(path, "2.1.1"); err != nil {
		t.Fatal(err)
	}
}

func TestCheckpointNotFresh(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.db")
	link := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "absent"), link); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"", "not SQLite"} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{path, dir, link, path + "?mode=rwc", filepath.Join(path, "child")} {
			for _, v := range []string{"2.1.0", "2.1.1"} {
				if st, err := OpenPanelStore(p, v); err == nil {
					st.Close()
					t.Errorf("%s treated %s as fresh", v, p)
				}
			}
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != data {
			t.Fatal("damaged DB overwritten", err)
		}
	}
}

func TestCheckpointReadyExactTag(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const main = "2.1.0"
	for _, v := range []string{"", "1", "garbage", "2.1.1", "fresh:2.1.1", "2.1.0-dev.1", "2.1.0 ", "v2.1.0"} {
		if err := st.SetSetting(checkpointKey+main, v); err != nil {
			t.Fatal(err)
		}
		if CheckpointReady(st.DB(), main) == nil {
			t.Errorf("accepted marker %q", v)
		}
		if err := st.SetSetting(checkpointKey+v, v); err != nil {
			t.Fatal(err)
		}
		if CheckpointReady(st.DB(), v) == nil {
			t.Errorf("accepted non-checkpoint %q", v)
		}
	}
}