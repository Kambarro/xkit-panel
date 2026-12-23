package balancer

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/store"
	"testing"
)

func TestPathProbe(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/probe.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	n := store.Node{ID: "node-path", Host: "127.0.0.1", Port: 1, Health: "degraded", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	c := NewController(st, nil)
	c.SetPathProbe(func(ctx context.Context, node store.Node) (bool, bool, float64) {
		c.SetPathProbe(nil)
		return node.ID == n.ID, true, 17
	})
	c.probeAllNodes(context.Background())
	var health string
	var latency float64
	if err := st.DB().QueryRow(`SELECT health,latency_ms FROM nodes WHERE id=?`, n.ID).Scan(&health, &latency); err != nil || health != "alive" || latency != 17 {
		t.Fatal(err, health, latency)
	}
	c.SetPathProbe(func(context.Context, store.Node) (bool, bool, float64) { return false, false, 0 })
	c.ProbeAWG = func(context.Context, string) (bool, float64) { return true, 23 }
	r := <-c.probeResults(context.Background(), []store.Node{n}, map[string]bool{n.ID: true}, 1)
	if r.known || r.ok || r.latency != 0 {
		t.Fatal(r)
	}
}
