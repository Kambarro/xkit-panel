package store_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
)

// The previous binary can read the schema but cannot enforce quarantine.
func TestDNSPreviousMain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	st, err := panelupdate.OpenPanelStore(path, "2.1.4")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.UpsertNode(store.Node{ID: "a", Host: "node.invalid", Enabled: true, Health: store.HealthUnverified}); err != nil {
		t.Fatal(err)
	}
	before, err := st.ExitDNSPolicy()
	if err != nil {
		t.Fatal(err)
	}
	after := before
	after.Common = []string{"1.1.1.1"}
	if err = st.SaveExitDNSPolicy(before, after); err != nil {
		t.Fatal(err)
	}
	if err = st.ActivateExitDNS("a", after, after, nil); err != nil {
		t.Fatal(err)
	}
	if st.DNSUpdateReady(t.Context()) {
		t.Fatal("incompatible health admitted")
	}
	if binary := os.Getenv("XKIT_TEST_PREVIOUS_MAIN"); binary != "" {
		if out, err := exec.Command(binary, "--check-db", path).CombinedOutput(); err != nil {
			t.Fatalf("MAIN DB: %v: %s", err, out)
		}
		t.Log("prior MAIN accepted SQLite schema; health admission remained blocked")
	}
	if _, err = st.DB().Exec(`UPDATE nodes SET health='alive' WHERE id='a'`); err != nil || !st.DNSUpdateReady(t.Context()) {
		t.Fatal("recovery not recognized", err)
	}
}
