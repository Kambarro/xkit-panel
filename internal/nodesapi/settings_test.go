package nodesapi

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestSettingsDuringSSHMigration(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	old := store.Node{ID: "n", Country: "DE", SSHPort: 22, Enabled: true}
	if err := st.UpsertNode(old); err != nil {
		t.Fatal(err)
	}
	a := NewDeps(Deps{Store: st, GetNode: func(id string) *store.Node {
		nodes, err := st.AllNodesFull()
		if err != nil || len(nodes) != 1 {
			t.Fatal(nodes, err)
		}
		if nodes[0].SSHPort == 22 {
			if _, err := st.DB().Exec(`UPDATE nodes SET ssh_port=41234,enabled=0,tunnel_cfg='new',note='keep' WHERE id=?`, id); err != nil {
				t.Fatal(err)
			}
		}
		return &nodes[0]
	}})
	w := httptest.NewRecorder()
	a.Settings(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"n","priority":7,"country":"nl","name":"test","capacity":18,"expiry":123,"price":2.5}`)))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	nodes, err := st.AllNodesFull()
	if err != nil || len(nodes) != 1 {
		t.Fatal(nodes, err)
	}
	n := nodes[0]
	if n.SSHPort != 41234 || n.Enabled || n.TunnelCfg != "new" || n.Note != "keep" || n.Priority != 7 || n.Country != "NL" || n.CountryCode == 0 || n.Name != "test" || n.Capacity != 18 || n.Expiry != 123 || n.Price != 2.5 {
		t.Fatalf("form overwrote concurrent changes or lost input: %+v", n)
	}
}
