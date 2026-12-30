package balancer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

const leaseNode = "node-de-1"

func leaseFixture(t *testing.T) (*store.Store, *Controller, *batchCounter) {
	t.Helper()
	st, c, rpc := batchFixture(t)
	if _, err := st.DB().Exec(`UPDATE nodes SET enabled=(id=?),port=443`, leaseNode); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting("node_path_v1:"+leaseNode, `{"Mode":"ipv4","Active":"ipv4","Host":"de1.test","Transport":"reality","Port":443}`); err != nil {
		t.Fatal(err)
	}
	bs := st.BalancerSettings()
	bs.ProbeSec = 300
	if err := st.SetBalancerSettings(bs); err != nil {
		t.Fatal(err)
	}
	c.ApplyBalancerSettings(bs)
	c.SetCascadeProbe(func(context.Context, store.Node) ProbeObservation {
		return ProbeObservation{Known: true, OK: true, RTT: 1, LeaseUntil: time.Now().Add(30 * time.Second), Route: [32]byte{1}}
	})
	return st, c, rpc
}

func TestDNSAssignmentLeaseManualFailover(t *testing.T) {
	st, c, _ := leaseFixture(t)
	ctx := t.Context()
	if _, err := st.DB().Exec(`UPDATE nodes SET enabled=1,health='down' WHERE id='node-de-2'`); err != nil {
		t.Fatal(err)
	}
	c.probeAllNodes(ctx)
	batchClient(t, st, "move", "DE", "node-de-2")
	moved, err := c.FailoverNode(ctx, "node-de-2", nil)
	if err != nil || moved != 1 {
		t.Fatalf("manual failover lost controller proof: %d %v", moved, err)
	}
	checkNode(t, st, "move", "DE", leaseNode)
}

func TestDNSAssignmentLeaseBeforeNextTick(t *testing.T) {
	for _, scenario := range []string{"cold", "restart", "expired", "invalidated", "config", "mode", "mtu", "no-proof"} {
		t.Run(scenario, func(t *testing.T) {
			st, c, _ := leaseFixture(t)
			ctx := t.Context()
			if scenario != "cold" {
				c.probeAllNodes(ctx)
				batchClient(t, st, "held", "DE", "")
				if _, err := c.PushAssignment(ctx, "held", "DE"); err != nil {
					t.Fatal(err)
				}
				checkNode(t, st, "held", "DE", leaseNode)
			}
			switch scenario {
			case "restart":
				c = NewController(st, c.xray)
			case "expired":
				c.bal.probeRun(leaseNode).LeaseUntil = time.Now().Add(-time.Second)
			case "invalidated":
				c.InvalidateProbe(leaseNode)
			case "config":
				if _, err := st.DB().Exec(`UPDATE nodes SET tunnel_cfg='changed'`); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := st.SetSetting("node_path_v1:"+leaseNode, `{"Mode":"auto","Active":"ipv4","Host":"de1.test","Transport":"reality","Port":443}`); err != nil {
					t.Fatal(err)
				}
			case "mtu":
				st.SetDefaultNodeMTU(1370)
			case "no-proof":
				if _, err := c.bal.RecordProbe(ctx, leaseNode, true); err != nil {
					t.Fatal(err)
				}
			}
			batchClient(t, st, "new", "DE", "")
			if n, err := c.bal.PickNode("DE", nil); err != nil || n != nil {
				t.Errorf("picker trusted persisted health: %v %v", n, err)
			}
			if _, err := c.PushAssignment(ctx, "new", "DE"); !errors.Is(err, ErrNoAliveNode) {
				t.Errorf("new placement: %v", err)
			}
			if err := c.SyncRulesChecked(ctx); err != nil {
				t.Fatal(err)
			}
			if got := baseRoute(t, c.xray, "new"); got != "blackhole" {
				t.Errorf("unguarded route: %s", got)
			}
			if scenario != "cold" {
				if got := baseRoute(t, c.xray, "held"); got != "blackhole" {
					t.Errorf("re-published unverified sticky: %s", got)
				}
				checkNode(t, st, "held", "DE", leaseNode)
			}
			if got := c.allNodes()[0]; got.Health != "alive" || got.HealthFails != 0 {
				t.Errorf("admission synthesized health: %s/%d", got.Health, got.HealthFails)
			}
		})
	}
}

func TestDNSAssignmentLeaseReserveAndRollback(t *testing.T) {
	st, c, _ := leaseFixture(t)
	ctx := t.Context()
	if _, err := st.DB().Exec(`UPDATE nodes SET enabled=1 WHERE id='node-de-2'`); err != nil {
		t.Fatal(err)
	}
	batchClient(t, st, "held", "DE", leaseNode)
	batchClient(t, st, "new", "DE", "")
	c.xray.Stats = batchStats{read: func() ([]string, error) { return []string{"held"}, nil }}
	c.reevaluate(ctx)
	for _, user := range []string{"held", "new"} {
		checkNode(t, st, user, "DE", "node-de-2")
		if got := baseRoute(t, c.xray, user); got != "node-de-2" {
			t.Fatal("wrong live fallback", got)
		}
	}
	batchClient(t, st, "stale", "DE", "")
	batchClient(t, st, "valid", "DE", "")
	c.probeAllNodes(ctx)
	in, err := c.bal.routingInputs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writes := in.guardedWrites([]store.Assignment{storeAssignment("valid", "DE", "node-de-2"), storeAssignment("stale", "DE", leaseNode)})
	c.InvalidateProbe(leaseNode)
	if err := st.SetAssignmentBatch(ctx, writes); err == nil {
		t.Fatal("batch trusted revoked proof")
	}
	for _, user := range []string{"valid", "stale"} {
		if a, err := st.GetAssignment(user, "DE"); a != nil || err != nil {
			t.Fatal("partial write", a, err)
		}
	}
}

func TestDNSAssignmentLeaseCommit(t *testing.T) {
	for _, scenario := range []string{"direct", "expired-after-rpc", "revoked-after-rpc", "changed-after-rpc"} {
		t.Run(scenario, func(t *testing.T) {
			st, c, rpc := leaseFixture(t)
			ctx := t.Context()
			batchClient(t, st, "new", "DE", "")
			if scenario == "direct" {
				if err := st.SetAssignmentBatch(ctx, []store.AssignmentChange{{Assignment: storeAssignment("new", "DE", leaseNode), ClientCountry: "DE"}}); err == nil {
					t.Fatal("batch bypassed missing lease")
				}
				return
			}
			c.probeAllNodes(ctx)
			if err := c.SyncRulesChecked(ctx); err != nil {
				t.Fatal(err)
			}
			changed := false
			rpc.afterApply = func() {
				changed = true
				switch scenario {
				case "expired-after-rpc":
					c.bal.probeRun(leaseNode).LeaseUntil = time.Now().Add(-time.Second)
				case "revoked-after-rpc":
					c.InvalidateProbe(leaseNode)
				case "changed-after-rpc":
					if _, err := st.DB().Exec(`UPDATE nodes SET tunnel_cfg='changed'`); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := c.PushAssignment(ctx, "new", "DE"); err == nil || !changed {
				t.Errorf("stale commit: changed=%v err=%v", changed, err)
			}
			if got, err := st.GetAssignment("new", "DE"); got != nil || err != nil {
				t.Errorf("stale row: %+v %v", got, err)
			}
			if got := baseRoute(t, c.xray, "new"); got != "blackhole" {
				t.Fatalf("no compensation: %s", got)
			}
		})
	}
}
