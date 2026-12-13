package panelupdate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func snapshotFixture(t *testing.T) (SnapshotSpec, string) {
	t.Helper()
	d := t.TempDir()
	bin := filepath.Join(d, "panel")
	db := filepath.Join(d, "panel.db")
	cfg := filepath.Join(d, "config")
	if err := os.WriteFile(bin, []byte("known-good-binary"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("current-config"), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("snapshot-test", "original"); err != nil {
		t.Fatal(err)
	}
	st.Close()
	return SnapshotSpec{BinPath: bin, DBPath: db, Dir: filepath.Join(d, "snapshot"), Build: BuildInfo{Version: "1.0.0", Channel: "main"}, ConfigFiles: []string{cfg}}, cfg
}
func TestSnapshotFailureCannotCreateCompletedBaseline(t *testing.T) {
	s, _ := snapshotFixture(t)
	good := s.DBPath
	s.DBPath = filepath.Join(t.TempDir(), "missing.db")
	if err := CreateSnapshot(s); err == nil {
		t.Fatal("snapshot of missing DB accepted")
	}
	if _, err := VerifySnapshot(s.Dir); err == nil {
		t.Fatal("partial snapshot is accepted as complete")
	}
	s.DBPath = good
	if err := CreateSnapshot(s); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySnapshot(s.Dir); err != nil {
		t.Fatal(err)
	}
}
func TestSnapshotDetectsTamperedMember(t *testing.T) {
	s, _ := snapshotFixture(t)
	if err := CreateSnapshot(s); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, "panel.db.snapshot"), []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySnapshot(s.Dir); err == nil {
		t.Fatal("corrupt baseline accepted")
	}
}
func TestSnapshotBinaryOnlyRestoreDoesNotOverwriteDB(t *testing.T) {
	s, cfg := snapshotFixture(t)
	if err := CreateSnapshot(s); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(s.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("snapshot-test", "new-data"); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if err := os.WriteFile(cfg, []byte("new-config"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := RestoreSnapshot(s.Dir, s.BinPath, s.DBPath, false); err != nil {
		t.Fatal(err)
	}
	st, err = store.Open(s.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.GetSetting("snapshot-test", ""); got != "new-data" {
		t.Fatalf("DB overwritten without explicit restore-data: %q", got)
	}
	st.Close()
	b, err := os.ReadFile(cfg)
	if err != nil || string(b) != "new-config" {
		t.Fatalf("config overwritten: %q %v", b, err)
	}
	if err := RestoreSnapshot(s.Dir, s.BinPath, s.DBPath, true); err != nil {
		t.Fatal(err)
	}
	st, err = store.Open(s.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got := st.GetSetting("snapshot-test", ""); got != "original" {
		t.Fatalf("explicit restore failed: %q", got)
	}
	b, err = os.ReadFile(cfg)
	if err != nil || string(b) != "current-config" {
		t.Fatalf("config restore failed: %q %v", b, err)
	}
}
