package balancer

import (
	"context"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestProbeRecoveryParentCancelled(t *testing.T) {
	st := testStore(t)
	c := NewController(st, nil)
	if _, err := st.DB().Exec(`UPDATE nodes SET enabled=(country='DE'),health='down',health_fails=3`); err != nil {
		t.Fatal(err)
	}
	const slow, fast = "node-de-1", "node-de-2"
	ok := ProbeObservation{Known: true, OK: true, RTT: 1}
	c.SetCascadeProbe(func(context.Context, store.Node) ProbeObservation { return ok })
	c.probeAllNodes(t.Context())
	c.probeAllNodes(t.Context())
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c.SetCascadeProbe(func(child context.Context, n store.Node) ProbeObservation {
		if n.ID == slow {
			// Cancel only after the other worker's third proof was recorded.
			for {
				c.mu.Lock()
				done := c.samples[fast] == 3
				c.mu.Unlock()
				if done || child.Err() != nil {
					break
				}
				time.Sleep(time.Millisecond)
			}
			cancel()
			return ProbeObservation{Known: true}
		}
		return ok
	})
	c.probeAllNodes(ctx)
	check := func(id, health, skip string, recovery, samples int) {
		t.Helper()
		for _, n := range c.allNodes() {
			if n.ID != id {
				continue
			}
			p := c.ProbeStatus(n)
			rows, err := st.NodeSamplesSince(id, 0)
			if err != nil || len(rows) != samples || n.Health != health || p.Recovery != recovery || p.Skip != skip || (p.SkippedAt != 0) != (skip != "") {
				t.Fatalf("%s: health=%s status=%+v samples=%d err=%v", id, n.Health, p, len(rows), err)
			}
			return
		}
		t.Fatal("missing node", id)
	}
	check(fast, "alive", "", 0, 3)
	check(slow, "down", CheckCancelled, 0, 2)
	c.SetCascadeProbe(func(context.Context, store.Node) ProbeObservation { return ok })
	c.probeAllNodes(t.Context())
	check(slow, "down", "", 1, 3)
}

func TestProbeRecoveryEvidence(t *testing.T) {
	const id = "node-de-1"
	for _, scenario := range []string{"busy", "changed", "unknown", "outage", "replaced", "stale", "toggled"} {
		t.Run(scenario, func(t *testing.T) {
			st := testStore(t)
			c := NewController(st, nil)
			if _, e := st.DB().Exec(`UPDATE nodes SET enabled=(id=?),health='down',health_fails=3`, id); e != nil {
				t.Fatal(e)
			}
			var known, success bool
			var observation ProbeObservation
			c.SetCascadeProbe(func(context.Context, store.Node) ProbeObservation {
				out := observation
				out.Known, out.OK, out.RTT = known, success, 1
				return out
			})
			run := func(k, ok bool) { known, success = k, ok; c.probeAllNodes(t.Context()) }
			status := func(want string, samples int) {
				t.Helper()
				var state string
				var count int
				if e := st.DB().QueryRow(`SELECT health,(SELECT count(*) FROM node_samples WHERE node_id=?) FROM nodes WHERE id=?`, id, id).Scan(&state, &count); e != nil || state != want || count != samples {
					t.Fatalf("health=%s samples=%d want=%s/%d err=%v", state, count, want, samples, e)
				}
			}
			run(true, true)
			status("down", 1)
			run(true, true)
			status("down", 2)
			total := 2
			switch scenario {
			case "busy", "changed":
				observation.Skip = RulesBusy
				run(false, false)
				observation.Skip = ""
				current := c.allNodes()[0]
				if p := c.ProbeStatus(current); p.Skip != RulesBusy || p.Recovery != 2 || p.SkippedAt == 0 {
					t.Fatal(p)
				}
				if scenario == "changed" {
					observation.Route[0]++
				}
			case "stale":
				c.bal.probeRun(id).expires = time.Now().Add(-time.Second)
			case "toggled":
				c.InvalidateProbe(id)
			case "outage":
				run(true, false)
				total++
			case "replaced":
				if _, e := st.DB().Exec(`UPDATE nodes SET port=8443 WHERE id=?`, id); e != nil {
					t.Fatal(e)
				}
			default:
				run(false, false)
			}
			status("down", total)
			run(true, true)
			total++
			if scenario != "busy" {
				status("down", total)
				run(true, true)
				total++
				status("down", total)
				run(true, true)
				total++
			}
			status("alive", total)
		})
	}
}
