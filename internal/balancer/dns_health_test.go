package balancer

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDNSHealthBoundedSticky(t *testing.T) {
	for _, scenario := range []string{"expiry", "restart", "change", "failure", "recovery"} {
		t.Run(scenario, func(t *testing.T) {
			st, c, _ := batchFixture(t)
			ctx := t.Context()
			const id = "node-de-1"
			batchClient(t, st, "held", "DE", id)
			if _, err := st.DB().Exec(`UPDATE nodes SET enabled=(id=?)`, id); err != nil {
				t.Fatal(err)
			}
			if err := c.SyncRulesChecked(ctx); err != nil {
				t.Fatal(err)
			}
			proof := ProbeObservation{Known: true, OK: true, RTT: 1, Route: [32]byte{1}}
			obs := proof
			c.SetCascadeProbe(func(context.Context, store.Node) ProbeObservation { return obs })
			c.probeAllNodes(ctx)
			batchClient(t, st, "new", "DE", "")
			obs = ProbeObservation{Skip: "dns_endpoint", Route: proof.Route}
			c.probeAllNodes(ctx)
			if _, err := c.PushAssignment(ctx, "new", "DE"); !errors.Is(err, ErrNoAliveNode) {
				t.Fatal("new admitted", err)
			}
			if got := baseRoute(t, c.xray, "new"); got != "blackhole" {
				t.Fatal("unprotected", got)
			}
			if got := baseRoute(t, c.xray, "held"); got != id {
				t.Fatal("brief DNS failure broke verified sticky", got)
			}
			want := "blackhole"
			switch scenario {
			case "expiry":
				// Expire the original proof. Neither local contention nor DNS extends it.
				c.bal.probeRun(id).stickyUntil = time.Now().Add(-time.Second)
				obs = ProbeObservation{Skip: RulesBusy}
			case "restart":
				c = NewController(st, c.xray)
				if err := c.SyncRulesChecked(ctx); err != nil {
					t.Fatal(err)
				}
			case "change":
				obs.Route[0]++
			case "failure":
				obs = ProbeObservation{Known: true}
			case "recovery":
				obs = proof
				for range 2 {
					c.probeAllNodes(ctx)
					if n, err := c.bal.PickNode("DE", nil); err != nil || n != nil {
						t.Fatal("premature admission", err)
					}
				}
				want = id
			}
			c.probeAllNodes(ctx)
			if got := baseRoute(t, c.xray, "held"); got != want {
				t.Fatalf("sticky=%s want %s", got, want)
			}
			if scenario == "recovery" {
				if n, err := c.bal.PickNode("DE", nil); err != nil || n == nil {
					t.Fatal("not recovered", err)
				}
			}
		})
	}
}

func TestDNSHealthStickyWithReserve(t *testing.T) {
	st, c, _ := batchFixture(t)
	ctx := t.Context()
	const id = "node-de-1"
	batchClient(t, st, "held", "DE", id)
	c.xray.Stats = batchStats{read: func() ([]string, error) { return []string{"held"}, nil }}
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	proof := ProbeObservation{Known: true, OK: true, RTT: 1, Route: [32]byte{1}}
	obs := proof
	c.SetCascadeProbe(func(_ context.Context, n store.Node) ProbeObservation {
		if n.ID == id {
			return obs
		}
		return proof
	})
	c.probeAllNodes(ctx)
	run := c.bal.probeRun(id)
	original := run.stickyUntil
	obs = ProbeObservation{Skip: "dns_endpoint", Route: proof.Route}
	for range 2 {
		c.probeAllNodes(ctx)
	}
	if original.IsZero() || run.stickyUntil != original {
		t.Fatal("skip extended trust")
	}
	if err := c.ReconcileBilling(ctx); err != nil {
		t.Fatal(err)
	}
	checkNode(t, st, "held", "DE", id)
	batchClient(t, st, "new", "DE", "")
	if _, err := c.PushAssignment(ctx, "new", "DE"); err != nil {
		t.Fatal(err)
	}
	checkNode(t, st, "new", "DE", "node-de-2")
	if _, err := c.PushAssignment(ctx, "held", "DE"); err != nil {
		t.Fatal(err)
	}
	checkNode(t, st, "held", "DE", id)
	run.stickyUntil = time.Now().Add(-time.Second)
	c.probeAllNodes(ctx)
	checkNode(t, st, "held", "DE", "node-de-2")
	if got := baseRoute(t, c.xray, "held"); got != "node-de-2" {
		t.Fatal(got)
	}
}

func TestDNSHealthMissingIdentity(t *testing.T) {
	st, c, _ := batchFixture(t)
	if _, err := st.DB().Exec(`UPDATE nodes SET health='unverified'`); err != nil {
		t.Fatal(err)
	}
	if _, err := c.bal.RecordProbe(t.Context(), "node-de-1", true); err == nil {
		t.Error("accepted boolean recovery without an identity")
	}
	c.SetCascadeProbe(func(context.Context, store.Node) ProbeObservation {
		return ProbeObservation{Known: true, OK: true, RTT: 1}
	})
	for range 3 {
		c.probeAllNodes(t.Context())
	}
	for _, n := range c.allNodes() {
		if n.Health != "unverified" || c.ProbeStatus(n).Recovery != 0 || c.samples[n.ID] != 0 {
			t.Fatal("anonymous success credited", n.Health, c.samples[n.ID])
		}
	}
}

func TestDNSHealthRealOutage(t *testing.T) {
	st, c, _ := batchFixture(t)
	ctx := t.Context()
	if _, err := st.DB().Exec(`UPDATE nodes SET enabled=(country='DE')`); err != nil {
		t.Fatal(err)
	}
	batchClient(t, st, "held", "DE", "node-de-1")
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	notified := 0
	c.NotifyAdmin = func(context.Context, string) error { notified++; return nil }
	obs := ProbeObservation{Skip: "dns_endpoint"}
	c.SetCascadeProbe(func(context.Context, store.Node) ProbeObservation { return obs })
	c.probeAllNodes(ctx)
	c.notifyPool(ctx, c.allNodes())
	if notified != 0 {
		t.Fatal("unconfirmed DNS outage reported as VPN down")
	}
	obs = ProbeObservation{Known: true}
	for i := 1; i <= 3; i++ {
		c.probeAllNodes(ctx)
		for _, n := range c.allNodes() {
			if !n.Enabled {
				continue
			}
			if n.HealthFails != i || (n.Health == "down") != (i == 3) {
				t.Fatalf("real failure %d: %s %d", i, n.Health, n.HealthFails)
			}
		}
		if got := baseRoute(t, c.xray, "held"); got != "blackhole" {
			t.Fatal("unverified route reopened", got)
		}
	}
	c.notifyPool(ctx, c.allNodes())
	if notified != 1 {
		t.Fatal("real outage not reported")
	}
	obs = ProbeObservation{Skip: "dns_endpoint"}
	c.probeAllNodes(ctx)
	for _, n := range c.allNodes() {
		if n.Enabled && (n.Health != "down" || n.HealthFails != 3) {
			t.Fatal("skip erased outage")
		}
	}
}

func TestDNSHealthQuarantine(t *testing.T) {
	st, c, _ := batchFixture(t)
	ctx := t.Context()
	const id = "node-de-1"
	batchClient(t, st, "held", "DE", id)
	batchClient(t, st, "new", "DE", "")
	if _, err := st.DB().Exec(`UPDATE nodes SET latency_ms=27,uptime_pct=97,quality_score=89`); err != nil {
		t.Fatal(err)
	}
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	obs := ProbeObservation{Skip: "dns_endpoint"}
	c.SetCascadeProbe(func(context.Context, store.Node) ProbeObservation { return obs })
	for range 4 {
		c.probeAllNodes(ctx)
	}
	for _, n := range c.allNodes() {
		p := c.ProbeStatus(n)
		if n.Health != "unverified" || n.HealthFails != 0 || p.Skip != obs.Skip || p.SkippedAt == 0 || p.Recovery != 0 {
			t.Errorf("%s: state=%s fails=%d probe=%+v", n.ID, n.Health, n.HealthFails, p)
		}
		samples, err := st.NodeSamplesSince(n.ID, 0)
		if err != nil || len(samples) != 0 || n.LatencyMs != 27 || n.UptimePct != 97 || n.QualityScore != 89 {
			t.Fatal("skip changed history or quality", err)
		}
	}
	if n, err := c.bal.PickNode("DE", nil); err != nil || n != nil {
		t.Error("unverified target eligible", err)
	}
	if _, err := c.PushAssignment(ctx, "new", "DE"); !errors.Is(err, ErrNoAliveNode) {
		t.Error("new placement", err)
	}
	for _, user := range []string{"held", "new"} {
		if got := baseRoute(t, c.xray, user); got != "blackhole" {
			t.Errorf("%s via %s", user, got)
		}
	}
	checkNode(t, st, "held", "DE", id)
	if err := st.SetAssignmentBatch(ctx, []store.AssignmentChange{{Assignment: storeAssignment("new", "DE", id), ClientCountry: "DE"}}); err == nil {
		t.Fatal("stale placement committed")
	}
	c = NewController(st, c.xray)
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	if got := baseRoute(t, c.xray, "held"); got != "blackhole" {
		t.Fatal("restart", got)
	}
	c.SetCascadeProbe(func(_ context.Context, n store.Node) ProbeObservation {
		if n.ID == "node-de-2" {
			return obs
		}
		return ProbeObservation{Skip: "dns_endpoint"}
	})
	for i, path := range []byte{1, 1, 2, 2, 2} {
		obs = ProbeObservation{Known: true, OK: true, RTT: 1, Route: [32]byte{path}}
		c.probeAllNodes(ctx)
		want := "blackhole"
		if i == 4 {
			want = "node-de-2"
		}
		if got := baseRoute(t, c.xray, "held"); got != want {
			t.Fatalf("proof %d: %s want %s", i, got, want)
		}
	}
	checkNode(t, st, "held", "DE", "node-de-2")
}
