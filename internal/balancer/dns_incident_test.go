package balancer

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDNSHealthIncidentWhileDown(t *testing.T) {
	st, c, _ := batchFixture(t)
	if _, err := st.DB().Exec(`UPDATE nodes SET health='down',health_fails=3`); err != nil {
		t.Fatal(err)
	}
	obs := ProbeObservation{Skip: DNSPathUnverified}
	c.SetCascadeProbe(func(context.Context, store.Node) ProbeObservation { return obs })
	c.probeAllNodes(t.Context())
	obs = ProbeObservation{Known: true, OK: true, RTT: 1, Route: [32]byte{1}}
	c.probeAllNodes(t.Context())
	obs = ProbeObservation{Skip: DNSEndpoint}
	c.probeAllNodes(t.Context())
	var count int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind='dns_health'`).Scan(&count); err != nil || count != 1 {
		t.Fatal("partial recovery reopened incident", count, err)
	}
}

func TestDNSHealthIncident(t *testing.T) {
	st, c, _ := batchFixture(t)
	ctx := t.Context()
	if _, err := st.DB().Exec(`UPDATE nodes SET enabled=(country='DE'),host='sensitive.invalid',tunnel_cfg='secret'`); err != nil {
		t.Fatal(err)
	}
	checkEvents := func(warn, end int) {
		t.Helper()
		rows, err := st.RecentEvents(100)
		if err != nil {
			t.Fatal(err)
		}
		var warnings, closed int
		for _, e := range rows {
			if e["kind"] != "dns_health" {
				continue
			}
			if e["severity"] == "warn" {
				warnings++
			} else {
				closed++
			}
			text := e["message"].(string)
			if strings.Contains(text, "sensitive") || strings.Contains(text, "secret") || strings.Contains(text, "node-de") || e["meta"] != "{}" {
				t.Fatal("raw event", e)
			}
		}
		if warnings != warn || closed != end {
			t.Fatalf("events %d/%d, expected %d/%d", warnings, closed, warn, end)
		}
	}
	probe := func(_ context.Context, n store.Node) ProbeObservation {
		if n.ID == "node-de-1" {
			return ProbeObservation{Skip: DNSEndpoint}
		}
		return ProbeObservation{Skip: DNSPathUnverified}
	}
	c.SetCascadeProbe(probe)
	for range 2 {
		c.probeAllNodes(ctx)
	}
	checkEvents(1, 0)
	// The journal must exist independently of Telegram. A restarted controller
	// should still be able to deliver this episode, but not log it twice.
	c = NewController(st, c.xray)
	c.SetCascadeProbe(probe)
	sent := make(chan string, 4)
	release := make(chan struct{})
	c.NotifyAdmin = func(ctx context.Context, text string) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("unbounded delivery")
		}
		sent <- text
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	c.monitorCascades(ctx)
	select {
	case text := <-sent:
		if !strings.Contains(text, "DNS") || strings.Contains(text, "sensitive") || strings.Contains(text, "secret") || strings.Contains(text, "node-de") || strings.Contains(text, "DOWN") {
			t.Fatal(text)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no aggregated warning")
	}
	c.monitorCascades(ctx)
	close(release)
	c.wg.Wait()
	checkEvents(1, 0)
	old := c
	c = NewController(st, c.xray)
	c.NotifyAdmin = old.NotifyAdmin
	c.SetCascadeProbe(probe)
	c.monitorCascades(ctx)
	c.wg.Wait()
	if len(sent) != 0 {
		t.Fatal("duplicate across restart")
	}
	c.SetCascadeProbe(func(context.Context, store.Node) ProbeObservation {
		return ProbeObservation{Known: true, OK: true, RTT: 1, Route: [32]byte{1}}
	})
	for range 2 {
		c.monitorCascades(ctx)
		checkEvents(1, 0)
	}
	c.monitorCascades(ctx)
	checkEvents(1, 1)
	c.SetCascadeProbe(probe)
	c.NotifyAdmin = func(context.Context, string) error { sent <- "failed"; return errors.New("secret") }
	for range 2 {
		c.monitorCascades(ctx)
		c.wg.Wait()
	}
	checkEvents(2, 1)
	if len(sent) != 1 {
		t.Fatal("missing error cooldown", len(sent))
	}
	c.lastNotify["dns_health"] = time.Now().Add(-24 * time.Hour)
	c.NotifyAdmin = old.NotifyAdmin
	c.monitorCascades(ctx)
	c.wg.Wait()
	if len(sent) != 2 {
		t.Fatal("failed attempt falsely marked sent")
	}
	checkEvents(2, 1)
}
