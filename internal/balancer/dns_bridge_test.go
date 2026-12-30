package balancer

import (
	"context"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDNSHealthExpiredPath(t *testing.T) {
	for _, scenario := range []string{"unverified", "busy", "late"} {
		t.Run(scenario, func(t *testing.T) {
			st, c, _ := batchFixture(t)
			ctx := t.Context()
			const id = "node-de-1"
			if _, err := st.DB().Exec(`UPDATE nodes SET enabled=(id=?)`, id); err != nil {
				t.Fatal(err)
			}
			batchClient(t, st, "held", "DE", id)
			if err := c.SyncRulesChecked(ctx); err != nil {
				t.Fatal(err)
			}
			proof := ProbeObservation{Known: true, OK: true, RTT: 1, Route: [32]byte{1}, LeaseUntil: time.Now().Add(time.Minute)}
			obs := proof
			c.SetCascadeProbe(func(context.Context, store.Node) ProbeObservation { return obs })
			c.probeAllNodes(ctx)
			if got := baseRoute(t, c.xray, "held"); got != id || c.samples[id] != 1 {
				t.Fatal("initial", got, c.samples[id])
			}
			obs = ProbeObservation{Skip: "dns_path_unverified", Route: proof.Route}
			switch scenario {
			case "busy":
				run := c.bal.probeRun(id)
				if !run.LeaseUntil.Equal(proof.LeaseUntil) {
					t.Fatal("lease deadline lost")
				}
				run.LeaseUntil = time.Now().Add(-time.Second)
				obs = ProbeObservation{Skip: PathBusy}
			case "late":
				obs = proof
				obs.LeaseUntil = time.Now().Add(-time.Second)
			}
			c.probeAllNodes(ctx)
			for _, n := range c.allNodes() {
				if n.ID != id {
					continue
				}
				if n.Health != "unverified" || n.HealthFails != 0 || c.samples[id] != 1 || c.ProbeStatus(n).Skip != "dns_path_unverified" {
					t.Fatalf("health=%s fails=%d samples=%d status=%+v", n.Health, n.HealthFails, c.samples[id], c.ProbeStatus(n))
				}
			}
			if got := baseRoute(t, c.xray, "held"); got != "blackhole" {
				t.Fatal("expired sticky", got)
			}
			obs = proof
			obs.LeaseUntil = time.Now().Add(time.Minute)
			for i, path := range []byte{1, 1, 2, 2, 2} {
				obs.Route[0] = path
				c.probeAllNodes(ctx)
				want := "blackhole"
				if i == 4 {
					want = id
				}
				if got := baseRoute(t, c.xray, "held"); got != want {
					t.Fatalf("proof %d: %s want %s", i, got, want)
				}
			}
		})
	}
}
