package restore

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestValidateArchiveDBNodeWarning(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "panel.db"), filepath.Join(dir, "archive.db")
	st, err := panelupdate.OpenPanelStore(src, "2.1.1")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.SetSetting("bal_node_alert_pct", "95"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertNode(store.Node{ID: "n", Host: "example.invalid", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetNodeWarning(t.Context(), "n", 90); err != nil {
		t.Fatal(err)
	}
	if err := store.SnapshotFile(src, dst); err != nil {
		t.Fatal(err)
	}
	if err := validateArchiveDB(dst); err != nil {
		t.Fatal(err)
	}
	if bin := os.Getenv("XKIT_TEST_PREVIOUS_MAIN"); bin != "" {
		if out, err := exec.Command(bin, "--check-db", dst).CombinedOutput(); err != nil {
			t.Fatalf("previous MAIN: %v: %s", err, out)
		}
	}
}
