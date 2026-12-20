package restore

import (
	"errors"
	"github.com/kambarro/xkit-panel/internal/store"
	"os"
	"strings"
	"testing"
)

type unhealthyRunner struct{ *FakeServiceRunner }

func TestMissingNodeKeyBeforeStop(t *testing.T) {
	d := t.TempDir()
	dep, s, _ := makeDeps(t, d)
	seedPanelDB(t, dep.DBPath, "CURRENT", "session", 0)
	p := d + "/arch.db"
	seedPanelDB(t, p, "OLD", "", 2)
	db, e := store.Open(p)
	if e != nil {
		t.Fatal(e)
	}
	if e = db.UpsertNode(store.Node{ID: "n", Host: "n.example", Enabled: true}); e != nil {
		t.Fatal(e)
	}
	db.Close()
	data, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	a := buildStdArchive(t, dep, data, true)
	dep.Services = unhealthyRunner{s}
	if err := Apply(a, dep); err == nil || !strings.Contains(err.Error(), "node_key") || len(s.Stopped) > 0 {
		t.Fatal("missing key reached services", err)
	}
}

func (u unhealthyRunner) Verify(path string, panel, xray bool) error {
	return errors.New("unhealthy after restart")
}
func TestMissingCoreBeforeStop(t *testing.T) {
	d := t.TempDir()
	dep, s, _ := makeDeps(t, d)
	seedPanelDB(t, dep.DBPath, "CURRENT", "session", 0)
	seedPanelDB(t, d+"/arch.db", "OLD", "", 2)
	data, e := os.ReadFile(d + "/arch.db")
	if e != nil {
		t.Fatal(e)
	}
	a := buildStdArchive(t, dep, data, false)
	dep.Services = unhealthyRunner{s}
	err := Apply(a, dep)
	if err == nil || len(s.Stopped) > 0 || !strings.Contains(err.Error(), "config.json") {
		t.Fatal("incomplete backup reached service stop", err)
	}
}
func TestVerifyAfterRestore(t *testing.T) {
	d := t.TempDir()
	dep, s, st := makeDeps(t, d)
	seedPanelDB(t, dep.DBPath, "CURRENT", "session", 0)
	seedPanelDB(t, d+"/arch.db", "OLD", "", 2)
	data, e := os.ReadFile(d + "/arch.db")
	if e != nil {
		t.Fatal(e)
	}
	a := buildStdArchive(t, dep, data, true)
	dep.Services = unhealthyRunner{s}
	err := Apply(a, dep)
	if err == nil || !strings.Contains(err.Error(), "unhealthy after restart") || st.Last().State != "error" || sessionCount(t, dep.DBPath) != 1 || clientCount(t, dep.DBPath) != 0 {
		t.Fatal("expected rollback on failed runtime verification", err, st.Last())
	}
	if !strings.Contains(st.Last().Message, "не удалось проверить службы") {
		t.Errorf("сообщение о проверке после восстановления: %s", st.Last().Message)
	}
}
