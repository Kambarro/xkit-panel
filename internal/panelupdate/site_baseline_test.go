package panelupdate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestSiteRecoveryBaseline(t *testing.T) {
	h := newWorkerHarness(t)
	st, err := store.Open(h.cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	check := func(want bool) {
		t.Helper()
		err := CheckSiteBaseline(h.cfg, st.DB())
		if (err == nil) != want {
			t.Fatalf("want ready=%t, err=%v", want, err)
		}
	}
	check(false)
	const v = "2.1.0"
	if err = recordCheckpoint(st, v, v); err != nil {
		t.Fatal(err)
	}
	check(false)
	h.spec.Dir = filepath.Join(filepath.Dir(h.cfg.DB), "stable-baseline")
	h.spec.ConfigFiles = h.cfg.Files
	snapshot := func(name string) {
		t.Helper()
		bin := nativeFixture(t, name)
		if err := BackupBinary(bin, h.spec.BinPath); err != nil {
			t.Fatal(err)
		}
		h.spec.Build, err = InspectBuild(h.spec.BinPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := CreateSnapshot(h.spec); err != nil {
			t.Fatal(err)
		}
	}
	snapshot("old")
	check(false)
	snapshot("site")
	check(true)
	if err = st.SetSetting(checkpointKey+v, ""); err != nil {
		t.Fatal(err)
	}
	check(false)
	snapshot("site")
	if err = recordCheckpoint(st, v, v); err != nil {
		t.Fatal(err)
	}
	check(false)
	snapshot("site")
	check(true)
	if _, err = st.DB().Exec(`CREATE TABLE future_schema(id integer)`); err != nil {
		t.Fatal(err)
	}
	check(false)
	if _, err = st.DB().Exec(`DROP TABLE future_schema`); err != nil {
		t.Fatal(err)
	}
	check(true)
	h.spec.Build.Commit = "other"
	if err = CreateSnapshot(h.spec); err != nil {
		t.Fatal(err)
	}
	check(false)
	snapshot("site")
	if err = os.WriteFile(filepath.Join(h.spec.Dir, "xkit-panel"), []byte("broken"), 0700); err != nil {
		t.Fatal(err)
	}
	check(false)
	snapshot("site")
	if err = os.WriteFile(filepath.Join(h.cfg.Root, "installed.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	check(false)
}
