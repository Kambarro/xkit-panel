package balancer

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	cmd "github.com/xtls/xray-core/app/router/command"
	xnet "github.com/xtls/xray-core/common/net"
)

func exhaustProvider(t *testing.T, s *store.Store) {
	t.Helper()
	nodes, err := s.AllNodesFull()
	if err != nil || len(nodes) == 0 {
		t.Fatal("no test nodes", err)
	}
	for _, n := range nodes {
		if err := s.SetNodeBilling(n.ID, 10, 1, 1, 80); err != nil {
			t.Fatal(err)
		}
		if err := s.AddNodeTraffic(n.ID, 8<<30); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProviderGuard(t *testing.T) {
	for _, mode := range []string{"ru-direct", "antifilter"} {
		t.Run(mode, func(t *testing.T) {
			s, c, _ := batchFixture(t)
			writeTestBlockedFiles(t, os.Getenv("xray.location.asset"))
			if err := s.SetRoutingMode(mode); err != nil {
				t.Fatal(err)
			}
			s.SetAntifilterState(antifilterStateForTest("xkit-blocked.dat", 1))
			if err := s.SetAlwaysRules(routing.AlwaysRules{DirectDomains: []string{"allowed.test"}, ProxyDomains: []string{"forced.ru"}, BlockDomains: []string{"blocked.ru"}}); err != nil {
				t.Fatal(err)
			}
			batchClient(t, s, "existing", "DE", "node-de-1")
			if err := c.SyncRulesChecked(t.Context()); err != nil {
				t.Fatal(err)
			}
			check := func(user, domain, want string) {
				t.Helper()
				r, err := c.xray.TestRoutingContext(t.Context(), &cmd.RoutingContext{InboundTag: "vless-in", User: user, TargetPort: 443, Network: xnet.Network_TCP, TargetDomain: domain})
				if err != nil || r.GetOutboundTag() != want {
					t.Errorf("%s %s: got %q want %q (%v)", user, domain, r.GetOutboundTag(), want, err)
				}
			}
			check("existing", "youtube.com", "node-de-1")
			exhaustProvider(t, s)
			c.reevaluate(t.Context())
			for _, user := range []string{"existing", "no-assignment"} {
				check(user, "youtube.com", "blackhole")
				check(user, "forced.ru", "blackhole")
				check(user, "allowed.test", "direct")
				check(user, "blocked.ru", "blackhole")
				check(user, "site.ru", "direct")
				if mode == "antifilter" {
					check(user, "other.test", "direct")
				} else {
					check(user, "other.test", "blackhole")
				}
			}
			data, err := os.ReadFile(masterConfigPath)
			if err != nil || !strings.Contains(string(data), "budget-deny") {
				t.Error("financial guard missing on disk")
			}
			if c.RulesMissing(t.Context()) {
				t.Error("false drift after limit")
			}
			if err := s.ResetNodeBillingPeriod("node-de-2", 1); err != nil {
				t.Fatal(err)
			}
			c.reevaluate(t.Context())
			check("existing", "youtube.com", "node-de-2")
			check("existing", "forced.ru", "node-de-2")
			nodes, _ := s.AllNodesFull()
			for _, n := range nodes {
				if err := s.ResetNodeBillingPeriod(n.ID, 2); err != nil {
					t.Fatal(err)
				}
			}
			c.reevaluate(t.Context())
			data, _ = os.ReadFile(masterConfigPath)
			if strings.Contains(string(data), "budget-deny") {
				t.Error("stale financial guard after reset")
			}
		})
	}
}

func TestProviderGuardPendingPlacement(t *testing.T) {
	for _, mode := range []string{"ru-direct", "antifilter"} {
		t.Run(mode, func(t *testing.T) {
			s, c, _ := batchFixture(t)
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			writeTestBlockedFiles(t, os.Getenv("xray.location.asset"))
			must(s.SetRoutingMode(mode))
			must(s.SetAntifilterState(antifilterStateForTest("xkit-blocked.dat", 1)))
			must(s.SetAlwaysRules(routing.AlwaysRules{ProxyDomains: []string{"forced.ru"}}))
			exhaustProvider(t, s)
			must(c.ReconcileBilling(ctx))
			batchClient(t, s, "new", "DE", "")
			c.xray.Stats = batchStats{read: func() ([]string, error) {
				if mode == "antifilter" {
					return nil, errors.New("stats unavailable")
				}
				return []string{"new"}, nil
			}}
			check := func(want string) {
				t.Helper()
				for domain, target := range map[string]string{"site.ru": "direct", "forced.ru": want, "youtube.com": want} {
					r, err := c.xray.TestRoutingContext(ctx, &cmd.RoutingContext{InboundTag: "vless-in", User: "new", TargetPort: 443, Network: xnet.Network_TCP, TargetDomain: domain})
					must(err)
					if got := r.GetOutboundTag(); got != target {
						t.Errorf("%s: got %s want %s", domain, got, target)
					}
				}
			}
			check("blackhole")
			must(s.ResetNodeBillingPeriod("node-de-2", 1))
			if mode == "antifilter" {
				must(c.SyncRulesChecked(ctx))
				check("blackhole")
				batchClient(t, s, "other", "DE", "")
				_, err := c.PushAssignment(ctx, "other", "DE")
				must(err)
				check("blackhole")
			}
			must(c.ReconcileBilling(ctx))
			check("node-de-2")
			checkNode(t, s, "new", "DE", "node-de-2")
		})
	}
}

func TestProviderGuardRecoveryAfterPartialPush(t *testing.T) {
	for _, disk := range []string{"guarded", "already-restored"} {
		t.Run(disk, func(t *testing.T) {
			s, c, rpc := batchFixture(t)
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			batchClient(t, s, "a", "DE", "node-de-1")
			batchClient(t, s, "b", "DE", "node-de-2")
			c.xray.Stats = batchStats{read: func() ([]string, error) { return []string{"a", "b"}, nil }}
			must(c.SyncRulesChecked(ctx))
			healthy := mustRead(t, masterConfigPath)
			must(s.SetAssignment(storeAssignment("b", "DE", "node-de-1")))
			exhaustProvider(t, s)
			must(c.ReconcileBilling(ctx))
			must(s.ResetNodeBillingPeriod("node-de-2", 1))
			_, err := c.PushAssignment(ctx, "b", "DE")
			must(err)
			if a, b := baseRoute(t, c.xray, "a"), baseRoute(t, c.xray, "b"); a != "blackhole" || b != "node-de-2" {
				t.Fatalf("partial recovery: a=%s b=%s", a, b)
			}
			must(s.ResetNodeBillingPeriod("node-de-1", 1))
			if disk == "already-restored" {
				must(WriteConfigAtomic(masterConfigPath, []byte(healthy)))
			}
			rpc.calls = 0
			must(c.ReconcileBilling(ctx))
			for email, node := range map[string]string{"a": "node-de-1", "b": "node-de-2"} {
				checkNode(t, s, email, "DE", node)
				if got := baseRoute(t, c.xray, email); got != node {
					t.Errorf("%s after recovery: got %s want %s", email, got, node)
				}
			}
			must(c.ReconcileBilling(ctx))
			if rpc.calls != 1 || mustRead(t, masterConfigPath) != healthy {
				t.Errorf("expected one recovery and original routing, replacements=%d", rpc.calls)
			}
		})
	}
}

func TestProviderGuardResetWhileAllDown(t *testing.T) {
	for _, mode := range []string{"ru-direct", "antifilter"} {
		t.Run(mode, func(t *testing.T) {
			s, c, _ := batchFixture(t)
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			writeTestBlockedFiles(t, os.Getenv("xray.location.asset"))
			must(s.SetRoutingMode(mode))
			must(s.SetAntifilterState(antifilterStateForTest("xkit-blocked.dat", 1)))
			must(s.SetAlwaysRules(routing.AlwaysRules{BlockDomains: []string{"blocked.ru"}}))
			batchClient(t, s, "a", "DE", "node-de-1")
			_, err := s.DB().Exec(`UPDATE nodes SET health='down'`)
			must(err)
			must(s.SetNodeBilling("node-de-1", 10, 1, 1, 80))
			check := func(want string) {
				t.Helper()
				must(c.ReconcileBilling(ctx))
				for domain, target := range map[string]string{"youtube.com": want, "blocked.ru": "blackhole", "site.ru": "direct"} {
					r, err := c.xray.TestRoutingContext(ctx, &cmd.RoutingContext{InboundTag: "vless-in", User: "a", TargetPort: 443, Network: xnet.Network_TCP, TargetDomain: domain})
					must(err)
					if got := r.GetOutboundTag(); got != target {
						t.Errorf("%s: got %s want %s", domain, got, target)
					}
				}
			}
			check("blackhole")
			ordinary := mustRead(t, masterConfigPath)
			if strings.Contains(ordinary, "budget-deny-") || c.budgetGuard {
				t.Fatal("technical outage reported as financial")
			}
			must(s.AddNodeTraffic("node-de-1", 8<<30))
			check("blackhole")
			if !c.budgetGuard || !strings.Contains(mustRead(t, masterConfigPath), "budget-deny-") {
				t.Fatal("missing financial guard")
			}
			must(s.ResetNodeBillingPeriod("node-de-1", 1))
			check("blackhole")
			if mustRead(t, masterConfigPath) != ordinary {
				t.Error("reset did not restore the ordinary all-down policy")
			}
		})
	}
}

func TestProviderGuardReentryAfterPush(t *testing.T) {
	s, c, _ := batchFixture(t)
	ctx := t.Context()
	batchClient(t, s, "existing", "DE", "node-de-1")
	exhaustProvider(t, s)
	for range 2 {
		if err := c.ReconcileBilling(ctx); err != nil {
			t.Fatal(err)
		}
	}
	deny := mustRead(t, masterConfigPath)
	if err := s.ResetNodeBillingPeriod("node-de-2", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PushAssignment(ctx, "existing", "DE"); err != nil {
		t.Fatal(err)
	}
	if got := baseRoute(t, c.xray, "existing"); got != "node-de-2" {
		t.Fatalf("reserve not in use: %s", got)
	}
	// The reserve exhausted before the next tick. Even a matching file
	// from an interrupted sync cannot prove that Xray is denying traffic.
	if err := s.AddNodeTraffic("node-de-2", 8<<30); err != nil {
		t.Fatal(err)
	}
	if err := WriteConfigAtomic(masterConfigPath, []byte(deny)); err != nil {
		t.Fatal(err)
	}
	if err := c.ReconcileBilling(ctx); err != nil {
		t.Fatal(err)
	}
	for _, user := range []string{"existing", "new"} {
		if got := baseRoute(t, c.xray, user); got != "blackhole" {
			t.Errorf("%s: live route after second outage: %s", user, got)
		}
	}
}

func TestProviderGuardNotify(t *testing.T) {
	s, c, _ := batchFixture(t)
	batchClient(t, s, "existing", "DE", "node-de-1")
	var calls int
	c.NotifyAdmin = func(ctx context.Context, msg string) error {
		calls++
		if !strings.Contains(msg, "трафик") || baseRoute(t, c.xray, "existing") != "blackhole" {
			t.Fatal("guard not confirmed before notification")
		}
		if calls == 1 {
			return errors.New("offline")
		}
		return nil
	}
	exhaustProvider(t, s)
	for range 3 {
		c.reevaluate(t.Context())
	}
	if calls != 2 {
		t.Fatalf("want one retry, got %d calls", calls)
	}
	if err := s.ResetNodeBillingPeriod("node-de-2", 1); err != nil {
		t.Fatal(err)
	}
	c.reevaluate(t.Context())
	exhaustProvider(t, s)
	c.reevaluate(t.Context())
	if calls != 3 {
		t.Fatal("no warning for new outage")
	}
}

func TestProviderGuardSolo(t *testing.T) {
	s, c, _ := batchFixture(t)
	exhaustProvider(t, s)
	if err := s.SetRoutingMode("solo"); err != nil {
		t.Fatal(err)
	}
	if err := c.SyncRulesChecked(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := baseRoute(t, c.xray, "solo"); got != "direct" {
		t.Fatal(got)
	}
}

func TestProviderGuardManaged(t *testing.T) {
	s, c, _ := batchFixture(t)
	cfg, err := s.GetAWGServer()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Managed = true
	if err := s.SaveAWGServer(*cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAlwaysRules(routing.AlwaysRules{ProxyIPs: []string{"10.77.1.1/32"}}); err != nil {
		t.Fatal(err)
	}
	exhaustProvider(t, s)
	c.reevaluate(t.Context())
	for _, tag := range []string{"vless-in", xray.ManagedAWGInboundTag} {
		for _, tc := range []struct {
			ip   []byte
			want string
		}{{[]byte{10, 77, 1, 1}, "blackhole"}, {[]byte{10, 77, 1, 2}, "direct"}, {[]byte{9, 9, 9, 9}, "blackhole"}} {
			r, err := c.xray.TestRoutingContext(t.Context(), &cmd.RoutingContext{InboundTag: tag, User: "no-assignment", TargetPort: 443, Network: xnet.Network_UDP, TargetIPs: [][]byte{tc.ip}})
			if err != nil || r.GetOutboundTag() != tc.want {
				t.Errorf("%s %v: got %q want %q (%v)", tag, tc.ip, r.GetOutboundTag(), tc.want, err)
			}
		}
	}
}
