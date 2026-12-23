package balancer

import (
	"context"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestAWGHealthUsesCascadeProbe(t *testing.T) {
	st := testStore(t)
	const nodeID = "node-awg-health"
	if err := st.UpsertNode(store.Node{
		ID: nodeID, Host: "127.0.0.1", Port: 1, Tunnel: "hysteria2",
		Health: "degraded", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAWGCascade(store.AWGCascade{
		NodeID: nodeID, MasterPriv: "private", MasterPub: "master", NodePub: "node", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	ctrl := NewController(st, nil)
	calls := 0
	ctrl.ProbeAWG = func(_ context.Context, id string) (bool, float64) {
		calls++
		if id != nodeID {
			t.Errorf("ProbeAWG node=%q, want %q", id, nodeID)
		}
		return true, 7
	}

	ctrl.probeAllNodes(context.Background())
	if calls != 1 {
		t.Fatalf("SOCKS ProbeAWG вызван %d раз, want 1", calls)
	}
	var health string
	if err := st.DB().QueryRow(`SELECT health FROM nodes WHERE id=?`, nodeID).Scan(&health); err != nil {
		t.Fatal(err)
	}
	if health != "alive" {
		t.Fatalf("health=%q после успешной SOCKS-пробы, want alive", health)
	}
}
