package restore

import (
	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/store"
	"os"
	"path/filepath"
	"testing"
)

func TestRestoreKeepsRecipientSuspended(t *testing.T) {
	d := t.TempDir()
	dep, _, _ := makeDeps(t, d)
	seedPanelDB(t, dep.DBPath, "current", "session", 1)
	src := filepath.Join(d, "archive.db")
	seedPanelDB(t, src, "other", "archive-session", 1)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{dep.DBPath, src} {
		s, err := store.Open(p)
		must(err)
		must(s.SetSetting("tg_admin", "222"))
		must(s.SetSetting("backup_tg_send", "1"))
		if p == dep.DBPath {
			must(s.SetSetting("backup_recipient", "111"))
		}
		must(s.Close())
	}
	data, err := os.ReadFile(src)
	must(err)
	must(Apply(buildStdArchive(t, dep, data, true), dep))
	s, err := store.Open(dep.DBPath)
	must(err)
	defer s.Close()
	if s.GetSetting("backup_recipient", "") != "111" || s.GetSetting("backup_tg_send", "") != "0" {
		t.Fatal("old database resumed delivery to changed destination")
	}
}
func TestRestorePreservesBackupPrivacy(t *testing.T) {
	d := t.TempDir()
	dep, _, _ := makeDeps(t, d)
	seedPanelDB(t, dep.DBPath, "current", "current-session", 1)
	src := filepath.Join(d, "archive.db")
	seedPanelDB(t, src, "other", "archive-session", 1)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(dep.DBPath)
	must(err)
	must(st.SetSetting("expert_mode", "1"))
	must(st.SetSetting("tg_admin", "111"))
	must(backup.Configure(nil, st, map[string]string{"backup_encrypt": "1", "password": t.Name(), "repeat": t.Name()}))
	want := st.GetSetting("backup_protection", "")
	must(st.Close())
	old, err := store.Open(src)
	must(err)
	must(old.SetSetting("tg_admin", "222"))
	must(old.SetSetting("backup_last", "100"))
	must(old.Close())
	data, err := os.ReadFile(src)
	must(err)
	must(Apply(buildStdArchive(t, dep, data, true), dep))
	st, err = store.Open(dep.DBPath)
	must(err)
	defer st.Close()
	mgr := backup.NewManager(st, d, dep.DBPath)
	if want == "" || st.GetSetting("backup_protection", "") != want || mgr.Settings().TGSend || !mgr.Settings().Enabled || mgr.Settings().LastBackup != 0 {
		t.Fatal("rollback lost encryption, restored stale copy timestamp or enabled a new recipient")
	}
}
