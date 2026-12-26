package balancer

import (
	"context"
	"errors"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestOutageReserveReturns(t *testing.T) {
	for _, scenario := range []string{"recovery", "restart", "restart-already-alive"} {
		t.Run(scenario, func(t *testing.T) {
			s, c, rpc := batchFixture(t)
			ctx := t.Context()
			batchClient(t, s, "stuck", "DE", "node-de-1")
			batchClient(t, s, "sticky", "DE", "node-de-2")
			c.xray.Stats = batchStats{read: func() ([]string, error) { return []string{"sticky", "stuck"}, nil }}
			if _, err := s.DB().Exec(`UPDATE nodes SET enabled=(country='DE'),health=CASE WHEN id='node-de-2' THEN 'degraded' ELSE 'down' END`); err != nil {
				t.Fatal(err)
			}
			if err := c.SyncRulesChecked(ctx); err != nil {
				t.Fatal(err)
			}
			if a, b := baseRoute(t, c.xray, "stuck"), baseRoute(t, c.xray, "sticky"); a != "blackhole" || b != "node-de-2" {
				t.Fatal(a, b)
			}
			c.SetPathProbe(func(context.Context, store.Node) (bool, bool, float64) { return true, false, 0 })
			c.probeAllNodes(ctx)
			if scenario == "restart-already-alive" {
				if err := s.SetNodeHealth("node-de-2", "alive", 0); err != nil {
					t.Fatal(err)
				}
			}
			if scenario != "recovery" {
				c = NewController(s, c.xray)
			}
			c.SetPathProbe(func(_ context.Context, n store.Node) (bool, bool, float64) { return true, n.ID == "node-de-2", 12 })
			c.probeAllNodes(ctx)
			checkNode(t, s, "stuck", "DE", "node-de-2")
			checkNode(t, s, "sticky", "DE", "node-de-2")
			if got := baseRoute(t, c.xray, "stuck"); got != "node-de-2" {
				t.Fatal(got)
			}
			calls := rpc.calls
			c.probeAllNodes(ctx)
			if rpc.calls != calls {
				t.Fatal("reapplied confirmed route")
			}
		})
	}
}

func TestOutageUnknownReserve(t *testing.T) {
	s, c, _ := batchFixture(t)
	ctx := t.Context()
	batchClient(t, s, "stuck", "DE", "node-de-1")
	batchClient(t, s, "new", "DE", "")
	if _, err := s.DB().Exec(`UPDATE nodes SET health=CASE WHEN id='node-de-2' THEN 'unknown' ELSE 'down' END`); err != nil {
		t.Fatal(err)
	}
	if n, err := c.bal.PickNode("DE", nil); err != nil || n != nil {
		t.Errorf("picked unknown: %v %v", n, err)
	}
	if n, err := c.bal.FailoverNode(ctx, "node-de-1", nil); err != nil || n != 0 {
		t.Errorf("moved to unknown: %d %v", n, err)
	}
	if _, err := c.PushAssignment(ctx, "new", "DE"); !errors.Is(err, ErrNoAliveNode) {
		t.Errorf("new assignment: %v", err)
	}
	for _, email := range []string{"stuck", "new"} {
		if got := baseRoute(t, c.xray, email); got != "blackhole" {
			t.Errorf("%s: %s", email, got)
		}
	}
	checkNode(t, s, "stuck", "DE", "node-de-1")
}

func TestOutageUnknownBeforeCommit(t *testing.T) {
	s := testStore(t)
	var changes []store.AssignmentChange
	for _, id := range []string{"node-de-1", "node-de-2"} {
		batchClient(t, s, id, "DE", "node-nl-1")
		changes = append(changes, store.AssignmentChange{Assignment: storeAssignment(id, "DE", id), PreviousNode: "node-nl-1", ClientCountry: "DE"})
	}
	if err := s.SetNodeHealth("node-de-2", "unknown", 0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAssignmentBatch(t.Context(), changes); err == nil {
		t.Error("committed unknown target")
	}
	for _, change := range changes {
		checkNode(t, s, change.Email, "DE", "node-nl-1")
	}
}

func TestOutageWaitingSticky(t *testing.T) {
	for _, state := range []string{"unknown", "degraded"} {
		t.Run(state, func(t *testing.T) {
			s, c, _ := batchFixture(t)
			batchClient(t, s, "active", "DE", "node-de-1")
			c.xray.Stats = batchStats{read: func() ([]string, error) { return []string{"active"}, nil }}
			if _, err := s.DB().Exec(`UPDATE nodes SET health=CASE WHEN id='node-de-1' THEN ? ELSE 'down' END`, state); err != nil {
				t.Fatal(err)
			}
			a, err := c.PushAssignment(t.Context(), "active", "DE")
			if err != nil || a == nil || a.NodeID != "node-de-1" {
				t.Fatalf("sticky lost: %v %v", a, err)
			}
			if got := baseRoute(t, c.xray, "active"); got != "node-de-1" {
				t.Fatal(got)
			}
		})
	}
}
