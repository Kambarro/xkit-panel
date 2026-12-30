package balancer

import (
	"context"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDNSAWGIncident(t *testing.T) {
	st, c, _ := batchFixture(t)
	const id = "node-de-1"
	if _, err := st.DB().Exec(`UPDATE nodes SET enabled=(id=?),health='alive'`, id); err != nil {
		t.Fatal(err)
	}
	var obs ProbeObservation
	c.SetCascadeProbe(func(context.Context, store.Node) ProbeObservation { return obs })
	check := func(reason, wantState string, samples uint64) {
		t.Helper()
		obs = ProbeObservation{Skip: reason, Route: [32]byte{1}}
		if reason == "" {
			obs.Known, obs.OK, obs.RTT = true, true, 1
		}
		c.probeAllNodes(t.Context())
		var state string
		var fails int
		if err := st.DB().QueryRow(`SELECT health,health_fails FROM nodes WHERE id=?`, id).Scan(&state, &fails); err != nil || state != wantState || fails != 0 || c.samples[id] != samples {
			t.Fatalf("state=%s fails=%d samples=%d err=%v", state, fails, c.samples[id], err)
		}
	}
	check("dns_exit", store.HealthUnverified, 0)
	check("", store.HealthUnverified, 1)
	check("dns_exit", store.HealthUnverified, 1)
	check("", store.HealthUnverified, 2)
	check("", store.HealthUnverified, 3)
	check("", "alive", 4)
	rows, err := st.RecentEvents(20)
	if err != nil {
		t.Fatal(err)
	}
	var opened, closed int
	for _, row := range rows {
		if row["kind"] != "dns_health" {
			continue
		}
		if row["severity"] == "warn" {
			text := row["message"].(string)
			if !strings.Contains(text, "AWG") || !strings.Contains(text, "контрольное имя") || strings.Contains(text, "Мастер") {
				t.Fatal(text)
			}
			opened++
		} else {
			closed++
		}
	}
	if opened != 1 || closed != 1 {
		t.Fatal("wrong AWG episode count", opened, closed)
	}
}
