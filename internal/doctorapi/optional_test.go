package doctorapi

import (
	"errors"
	"testing"

	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestOptionalDiagnostics(t *testing.T) {
	a := agentDoctor(t)
	st := a.Store
	mgr := backup.NewManager(st, t.TempDir(), "")
	a.BackupMgr = func() *backup.Manager { return mgr }
	a.Congestion = func() (string, error) { return "cubic", nil }
	a.SSHNode = func(store.Node, string) (string, error) {
		return `[{"id":"bbr","status":"warn","detail":"Не включён"},{"id":"xray","status":"error"}]`, nil
	}
	if err := st.SetSetting("backup_enabled", "0"); err != nil {
		t.Fatal(err)
	}
	check := func(want map[string]string) {
		t.Helper()
		got := map[string]Check{}
		for _, c := range a.Checks() {
			got[c.ID] = c
		}
		for id, status := range want {
			if c := got[id]; c.Status != status || (status == "unknown" || status == "info") && c.Fixable {
				t.Errorf("want %s = %s, got %+v", id, status, c)
			}
		}
	}
	check(map[string]string{"bbr": "info", "node_Test_bbr": "info", "node_Test_xray": "error", "backup": "info", "sub": "info", "f2b": "warn", "ufw": "warn", "reality": "error"})
	if v, err := st.GetSettingChecked("sub_prefix", ""); err != nil || v != "" {
		t.Error("diagnostics changed subscription settings")
	}
	if err := st.SetSetting("backup_enabled", "1"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`DROP TABLE clients`); err != nil {
		t.Fatal(err)
	}
	a.Congestion = func() (string, error) { return "", errors.New("unavailable") }
	check(map[string]string{"bbr": "unknown", "sub": "unknown", "backup": "warn"})
	if _, err := st.DB().Exec(`DROP TABLE settings`); err != nil {
		t.Fatal(err)
	}
	check(map[string]string{"sub": "unknown", "backup": "unknown"})
}
