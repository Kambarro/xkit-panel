package balancer

import (
	"bytes"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/xray"
)

func TestProviderGuardLive(t *testing.T) {
	s, xc, c, port, _, _ := baseSetup(t)
	const user = "client@example.com"
	batchClient(t, s, user, "NL", "node-nl-1")
	if err := c.SyncRulesChecked(t.Context()); err != nil {
		t.Fatal(err)
	}
	endpoint, closeTarget := afTargetServer(t)
	defer closeTarget()
	check := func(want string, allowed bool) {
		t.Helper()
		if got := afRouteBlocked(t, xc, user); got != want {
			t.Fatalf("route=%s want=%s", got, want)
		}
		b, err := afVlessFetchDomain(t, port, "youtube.com", endpoint, []byte("GET / HTTP/1.1\r\nHost: youtube.com\r\nConnection: close\r\n\r\n"))
		if bytes.Contains(b, []byte("200-OK")) != allowed {
			t.Fatalf("unexpected marker, err=%v", err)
		}
	}
	// Start one byte under the limit; the real request must trigger enforcement
	// in the accounting tick itself without waiting for periodic reevaluation.
	now := time.Now().Unix()
	nodes, err := s.AllNodesFull()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if err := s.SetNodeBilling(n.ID, 10, 1, 1, 80); err != nil {
			t.Fatal(err)
		}
		if err := s.ResetNodeBillingPeriod(n.ID, now); err != nil {
			t.Fatal(err)
		}
		used := int64(8 << 30)
		if n.ID == "node-nl-1" {
			used--
		}
		if err := s.AddNodeTraffic(n.ID, used); err != nil {
			t.Fatal(err)
		}
	}
	check("node-nl-1", true)
	c.collectNodeTraffic(t.Context(), now)
	check("blackhole", false)
	if err := s.SetAlwaysRules(routing.AlwaysRules{DirectDomains: []string{"youtube.com"}}); err != nil {
		t.Fatal(err)
	}
	if err := c.SyncRulesChecked(t.Context()); err != nil {
		t.Fatal(err)
	}
	check("direct", true)
	if err := s.SetAlwaysRules(routing.AlwaysRules{}); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetNodeBillingPeriod("node-nl-2", now); err != nil {
		t.Fatal(err)
	}
	c.reevaluate(t.Context())
	check("node-nl-2", true)
}

func TestProviderGuardRuntimeDiffersFromDisk(t *testing.T) {
	s, c, _ := batchFixture(t)
	exhaustProvider(t, s)
	if err := c.SyncRulesChecked(t.Context()); err != nil {
		t.Fatal(err)
	}
	// A previous apply saved the file before Xray acknowledged it.
	bare, err := xray.ParseRoutingConfig(`{"rules":[{"type":"field","port":"0-65535","outboundTag":"direct"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.xray.ReplaceRules(t.Context(), bare.Rule, nil); err != nil {
		t.Fatal(err)
	}
	c = NewController(s, c.xray)
	c.reevaluate(t.Context())
	if got := baseRoute(t, c.xray, "new"); got != "blackhole" {
		t.Fatalf("stale runtime: %s", got)
	}
}
