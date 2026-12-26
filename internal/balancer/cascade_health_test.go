package balancer

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestCascadeSilentUDPIsNotHealth(t *testing.T) {
	ln, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c := new(Controller)
	n := store.Node{ID: "silent", Tunnel: "hysteria2", Host: "127.0.0.1", Port: ln.LocalAddr().(*net.UDPAddr).Port}
	if got := c.probeOne(t.Context(), n, false, 1); got.ok || got.latency != 0 {
		t.Fatalf("no server or replies, got success=%v latency=%v", got.ok, got.latency)
	}
}

func TestCascadeNoFallbackAfterUnknown(t *testing.T) {
	st := testStore(t)
	c := NewController(st, nil)
	if _, err := st.DB().Exec(`UPDATE nodes SET enabled=(id='node-de-1'),host='127.0.0.1',port=1`); err != nil {
		t.Fatal(err)
	}
	c.SetPathProbe(func(context.Context, store.Node) (bool, bool, float64) { return false, false, 0 })
	c.probeAllNodes(t.Context())
	rows, err := st.NodeSamplesSince("node-de-1", time.Now().Unix()-10)
	if err != nil || len(rows) != 0 {
		t.Fatalf("unknown counted: %d samples %v", len(rows), err)
	}
}
func TestCascadeIsolationAndRecovery(t *testing.T) {
	st := testStore(t)
	b := New(st, nil)
	const id = "node-de-1"
	ctx := t.Context()
	for i := 1; i <= 3; i++ {
		down, err := b.RecordProbe(ctx, id, false)
		if err != nil || down != (i == 3) {
			t.Fatalf("failure %d: down=%v err=%v", i, down, err)
		}
		if n, err := b.PickNode("DE", nil); err != nil || n == nil || n.ID == id {
			t.Fatal("suspect chosen for new client")
		}
	}
	for i, ok := range []bool{true, true, false, true, true, true} {
		if _, err := b.RecordProbe(ctx, id, ok); err != nil {
			t.Fatal(err)
		}
		var state string
		if err := st.DB().QueryRow(`SELECT health FROM nodes WHERE id=?`, id).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if (state == "alive") != (i == 5) {
			t.Fatalf("recovery step %d: %s", i, state)
		}
	}
}
func TestCascadeStaleObservation(t *testing.T) {
	st := testStore(t)
	c := NewController(st, nil)
	if _, err := st.DB().Exec(`UPDATE nodes SET enabled=(id='node-de-1')`); err != nil {
		t.Fatal(err)
	}
	c.SetPathProbe(func(ctx context.Context, n store.Node) (bool, bool, float64) {
		if _, e := st.DB().Exec(`UPDATE nodes SET port=8443 WHERE id=?`, n.ID); e != nil {
			t.Error(e)
		}
		return true, false, 0
	})
	c.probeAllNodes(t.Context())
	var fails int
	if e := st.DB().QueryRow(`SELECT health_fails FROM nodes WHERE id='node-de-1'`).Scan(&fails); e != nil || fails != 0 {
		t.Fatal("changed endpoint credited", fails, e)
	}
}
func TestCascadeAutomaticRetryLive(t *testing.T) {
	st, c, rpc := batchFixture(t)
	ctx := t.Context()
	const id = "node-de-1"
	const email = "auto@example.invalid"
	batchClient(t, st, email, "DE", id)
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	c.SetPathProbe(func(_ context.Context, n store.Node) (bool, bool, float64) { return true, n.ID != id, 12 })
	for range 2 {
		c.probeAllNodes(ctx)
		checkNode(t, st, email, "DE", id)
	}
	failed := &r09FailAdd{RoutingServiceClient: rpc}
	c.xray.Routing = failed
	c.probeAllNodes(ctx)
	if failed.calls == 0 {
		t.Fatal("no attempt")
	}
	checkNode(t, st, email, "DE", id)
	c.xray.Routing = rpc
	c.probeAllNodes(ctx)
	checkNode(t, st, email, "DE", "node-de-2")
	if route := baseRoute(t, c.xray, email); route != "node-de-2" {
		t.Fatal("incorrect running route", route)
	}
	calls := rpc.calls
	c.probeAllNodes(ctx)
	if rpc.calls != calls {
		t.Fatal("reapplied confirmed route")
	}
}

func TestCascadeDegradedSessionIsNotOutage(t *testing.T) {
	st := testStore(t)
	c := NewController(st, nil)
	n := c.allNodes()[0]
	c.loads[n.ID] = NodeLoad{Clients: 1}
	for range 3 {
		c.observeTraffic(n.ID, 100, 0)
	}
	c.SetPathProbe(func(context.Context, store.Node) (bool, bool, float64) { return true, true, 11 })
	c.probeAllNodes(t.Context())
	nodes, _ := st.AllNodesFull()
	if nodes[0].Health != "degraded" || nodes[0].HealthFails != 0 || nodes[0].QualityScore != 0 {
		t.Fatal("fresh session hid stalled traffic or forced failover")
	}
	c.observeTraffic(n.ID, 100, 250)
	c.probeAllNodes(t.Context())
	nodes, _ = st.AllNodesFull()
	if nodes[0].Health != "alive" {
		t.Fatal("stale suspicion")
	}
}
func TestCascadeAcceleratedConfirmedFailover(t *testing.T) {
	st, c, _ := batchFixture(t)
	ctx := t.Context()
	const id = "node-de-1"
	const email = "confirm@example.invalid"
	batchClient(t, st, email, "DE", id)
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	c.SetPathProbe(func(_ context.Context, n store.Node) (bool, bool, float64) { return true, n.ID != id, 14 })
	c.monitorCascades(ctx)
	checkNode(t, st, email, "DE", "node-de-2")
	if route := baseRoute(t, c.xray, email); route != "node-de-2" {
		t.Fatal("wrong live assignment", route)
	}
	for _, n := range c.allNodes() {
		want := uint64(1)
		if n.ID == id {
			want = 3
		}
		if c.samples[n.ID] != want {
			t.Fatal(n.ID, c.samples[n.ID])
		}
	}
}
func TestCascadeNoBurstOnCommonLoss(t *testing.T) {
	st := testStore(t)
	c := NewController(st, nil)
	c.SetPathProbe(func(context.Context, store.Node) (bool, bool, float64) { return true, false, 0 })
	c.monitorCascades(t.Context())
	for _, n := range c.allNodes() {
		if n.HealthFails != 1 || n.Health != "degraded" || n.LatencyMs != 0 {
			t.Fatal(n.ID, n.Health, n.HealthFails)
		}
	}
}
