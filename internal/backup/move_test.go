package backup

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/store"
	"os"
	"testing"
)

func TestMoveMissingCore(t *testing.T) {
	d := t.TempDir()
	p := d + "/panel.db"
	s, e := store.Open(p)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	m := NewManager(s, d, p)
	m.SetRuntime("test", "audit.example", d+"/missing.json")
	_, e = m.Create(context.Background())
	if e == nil || s.GetSetting("backup_last", "") != "0" || len(m.List()) != 0 {
		t.Fatal("partial backup published")
	}
	if e = os.WriteFile(d+"/missing.json", []byte(`{"inbounds":[{"tag":"api-in"}]}`), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Create(context.Background()); e == nil {
		t.Fatal("missing tunnel accepted")
	}
	if e = os.WriteFile(d+"/tunnel.env", []byte("tunnel_uuid=test"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = s.UpsertNode(store.Node{ID: "n", Host: "n.example", Enabled: true}); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Create(context.Background()); e == nil || len(m.List()) != 0 || s.GetSetting("backup_last", "") != "0" {
		t.Fatal("published without node_key")
	}
	if e = os.WriteFile(d+"/node_key", []byte("invalid"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Create(context.Background()); e == nil {
		t.Fatal("invalid key accepted")
	}
	if _, e = s.DB().Exec(`DELETE FROM nodes`); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(d + "/node_key"); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Create(context.Background()); e != nil {
		t.Fatal(e)
	}
}
