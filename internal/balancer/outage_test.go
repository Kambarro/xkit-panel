package balancer

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/xray"
	cmd "github.com/xtls/xray-core/app/router/command"
	xnet "github.com/xtls/xray-core/common/net"
	"google.golang.org/grpc"
)

func TestOutageDuringPlacement(t *testing.T) {
	for _, mode := range []string{"ru-direct", "antifilter"} {
		t.Run(mode, func(t *testing.T) {
			s, c, _ := batchFixture(t)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx := t.Context()
			writeTestBlockedFiles(t, os.Getenv("xray.location.asset"))
			must(s.SetRoutingMode(mode))
			must(s.SetAntifilterState(antifilterStateForTest("xkit-blocked.dat", 1)))
			must(s.SetAlwaysRules(routing.AlwaysRules{DirectDomains: []string{"allowed.test"}, ProxyDomains: []string{"forced.ru"}, BlockDomains: []string{"blocked.ru"}}))
			_, err := s.DB().Exec(`UPDATE awg_server SET managed=1`)
			must(err)
			batchClient(t, s, "held", "DE", "node-de-1")
			batchClient(t, s, "other", "NL", "node-nl-1")
			must(s.SetAdsBlock("held", 1))
			c.NotifyAdmin = func(context.Context, string) error { t.Error("technical outage notified as billing"); return nil }
			must(c.SyncRulesChecked(ctx))
			check := func(user, want string) {
				t.Helper()
				for _, inbound := range []string{"vless-in", xray.ManagedAWGInboundTag} {
					rest := want
					if inbound == "vless-in" && mode == "antifilter" {
						rest = "direct"
					}
					cases := map[string]string{"site.ru": "direct", "allowed.test": "direct", "forced.ru": want, "blocked.ru": "blackhole", "youtube.com": want, "other.test": rest}
					if user == "held" {
						cases["ads.example.invalid"] = "blackhole"
					}
					for domain, target := range cases {
						r, e := c.xray.TestRoutingContext(ctx, &cmd.RoutingContext{InboundTag: inbound, User: user, TargetPort: 443, Network: xnet.Network_TCP, TargetDomain: domain, SourceIPs: [][]byte{xray.ManagedAWGVerifiedSource.AsSlice()}})
						must(e)
						if r.GetOutboundTag() != target {
							t.Errorf("%s %s %s got %s want %s", inbound, user, domain, r.GetOutboundTag(), target)
						}
					}
				}
			}
			must(s.SetNodeHealth("node-de-1", "down", 3))
			must(s.SetNodeHealth("node-nl-1", "degraded", 1))
			must(c.SyncRulesChecked(ctx)) // between health update and batch failover
			check("held", "blackhole")
			check("other", "node-nl-1")
			checkNode(t, s, "held", "DE", "node-de-1")
			n, err := c.bal.FailoverNode(ctx, "node-de-1", nil)
			must(err)
			if n != 1 {
				t.Fatal(n)
			}
			check("held", "node-de-2")
			batchClient(t, s, "new", "DE", "")
			must(c.SyncRulesChecked(ctx))
			check("new", "blackhole")
			check("held", "node-de-2")
			_, err = s.DB().Exec(`UPDATE nodes SET health='down'`)
			must(err)
			_, err = c.PushAssignment(ctx, "new", "DE")
			if !errors.Is(err, ErrNoAliveNode) {
				t.Fatal(err)
			}
			check("held", "blackhole")
			check("other", "blackhole")
			checkNode(t, s, "held", "DE", "node-de-2")
			must(s.SetNodeHealth("node-de-2", "alive", 0))
			must(c.ReconcileBilling(ctx))
			check("held", "node-de-2")
			check("new", "node-de-2")
		})
	}
}

func TestOutageWithoutAssignments(t *testing.T) {
	s, c, rpc := batchFixture(t)
	if _, err := s.DB().Exec(`UPDATE nodes SET health='down'`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := c.ReconcileBilling(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if got := baseRoute(t, c.xray, "new"); got != "blackhole" || rpc.calls != 1 {
		t.Fatal(got, rpc.calls)
	}
	if err := s.SetNodeHealth("node-de-1", "unknown", 0); err != nil {
		t.Fatal(err)
	}
	if err := c.ReconcileBilling(t.Context()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(mustRead(t, masterConfigPath), "node-deny-") {
		t.Fatal("unknown treated as down")
	}
}

type unreadableRouting struct{ cmd.RoutingServiceClient }

func (unreadableRouting) ListRule(context.Context, *cmd.ListRuleRequest, ...grpc.CallOption) (*cmd.ListRuleResponse, error) {
	return nil, errors.New("offline ListRule")
}

func bareLive(t *testing.T, c *Controller) {
	t.Helper()
	bare, err := xray.ParseRoutingConfig(`{"rules":[{"type":"field","port":"0-65535","outboundTag":"direct"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.xray.ReplaceRules(t.Context(), bare.Rule, nil); err != nil {
		t.Fatal(err)
	}
}

func TestOutageFailoverReceipt(t *testing.T) {
	for _, mode := range []string{"ru-direct", "antifilter"} {
		for _, failure := range []string{"drift", "read"} {
			t.Run(mode+"/"+failure, func(t *testing.T) {
				s, c, rpc := batchFixture(t)
				ctx := t.Context()
				writeTestBlockedFiles(t, os.Getenv("xray.location.asset"))
				if err := s.SetRoutingMode(mode); err != nil {
					t.Fatal(err)
				}
				if err := s.SetAntifilterState(antifilterStateForTest("xkit-blocked.dat", 1)); err != nil {
					t.Fatal(err)
				}
				batchClient(t, s, "a", "DE", "node-de-1")
				if err := c.SyncRulesChecked(ctx); err != nil {
					t.Fatal(err)
				}
				before := mustRead(t, masterConfigPath)
				if err := s.SetNodeHealth("node-de-1", "down", 3); err != nil {
					t.Fatal(err)
				}
				rpc.afterApply = func() {
					if failure == "read" {
						c.xray.Routing = unreadableRouting{rpc}
					} else {
						bareLive(t, c)
					}
				}
				moved, err := c.bal.FailoverNode(ctx, "node-de-1", nil)
				c.xray.Routing = rpc
				if err == nil || moved != 0 {
					t.Fatalf("unverified migration: %d %v", moved, err)
				}
				checkNode(t, s, "a", "DE", "node-de-1")
				if before != mustRead(t, masterConfigPath) || afRouteBlocked(t, c.xray, "a") != "node-de-1" {
					t.Fatal("rollback lost previous route")
				}
				if err := c.ReconcileBilling(ctx); err != nil {
					t.Fatal(err)
				}
				checkNode(t, s, "a", "DE", "node-de-2")
				if got := afRouteBlocked(t, c.xray, "a"); got != "node-de-2" {
					t.Fatal(got)
				}
				bareLive(t, c)
				if n, err := c.bal.FailoverNode(ctx, "node-de-1", nil); err != nil || n != 0 {
					t.Fatal(n, err)
				}
				if got := afRouteBlocked(t, c.xray, "a"); got != "node-de-2" {
					t.Fatalf("disk matched, live still %s", got)
				}
			})
		}
	}
}

func TestOutageOfflineGuardRetry(t *testing.T) {
	s, c, rpc := batchFixture(t)
	ctx := t.Context()
	batchClient(t, s, "a", "DE", "node-de-1")
	if _, err := s.DB().Exec(`UPDATE nodes SET health='down'`); err != nil {
		t.Fatal(err)
	}
	c.xray.Routing = unreadableRouting{&r09FailAdd{RoutingServiceClient: rpc}}
	if _, err := c.bal.FailoverNode(ctx, "node-de-1", nil); err == nil {
		t.Fatal("accepted offline core")
	}
	if !strings.Contains(mustRead(t, masterConfigPath), "node-deny-rest") {
		t.Fatal("unprotected restart")
	}
	c.xray.Routing = rpc
	for range 2 {
		if err := c.ReconcileBilling(ctx); err != nil {
			t.Fatal(err)
		}
		if got := baseRoute(t, c.xray, "a"); got != "blackhole" {
			t.Fatal(got)
		}
		checkNode(t, s, "a", "DE", "node-de-1")
		bareLive(t, c)
	}
	rpc.afterApply = func() { bareLive(t, c) }
	if err := c.SyncRulesChecked(ctx); err == nil {
		t.Fatal("sync accepted drift")
	}
	if err := c.ReconcileBilling(ctx); err != nil {
		t.Fatal(err)
	}
	if got := baseRoute(t, c.xray, "a"); got != "blackhole" {
		t.Fatal(got)
	}
}

func TestOutageDriftStaleRules(t *testing.T) {
	s, c, _ := batchFixture(t)
	ctx := t.Context()
	batchClient(t, s, "a", "DE", "node-de-1")
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.SetRoutingMode("solo"); err != nil {
		t.Fatal(err)
	}
	if drift, err := c.RulesMissingChecked(ctx); err != nil || !drift {
		t.Fatalf("stale user rule: drift=%v err=%v", drift, err)
	}
	if err := s.SetRoutingMode("ru-direct"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`UPDATE nodes SET health='down'`); err != nil {
		t.Fatal(err)
	}
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.xray.AddUserRule(ctx, xray.UserRule{RuleTag: "c:orphan:DE", Email: "orphan", OutboundTag: "node-de-2"}); err != nil {
		t.Fatal(err)
	}
	if drift, err := c.RulesMissingChecked(ctx); err != nil || !drift {
		t.Fatalf("extra user rule: drift=%v err=%v", drift, err)
	}
}

// Distinct local target servers make a direct fallback visible even on HTTP success.
func TestOutageRestartLive(t *testing.T) {
	for _, mode := range []string{"ru-direct", "antifilter"} {
		t.Run(mode, func(t *testing.T) {
			bin := afRealXrayBin(t)
			assets := writeTestGeoFiles(t)
			writeTestBlockedFiles(t, assets)
			ctx := t.Context()
			s := testStore(t)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(s.SetRoutingMode(mode))
			must(s.SetAntifilterState(antifilterStateForTest("xkit-blocked.dat", 1)))
			must(s.SetAlwaysRules(routing.AlwaysRules{DirectDomains: []string{"allowed.test"}, BlockDomains: []string{"blocked.ru"}, ProxyDomains: []string{"forced.ru"}}))
			const user = "client@example.com"
			batchClient(t, s, user, "DE", "node-de-1")
			api, port := freeTCPPort(t), freeTCPPort(t)
			addr := fmt.Sprintf("127.0.0.1:%d", api)
			config := afStickyMasterConfig(t, api, port)
			var hits atomic.Int32
			for _, tag := range []string{"direct", "node-nl-1", "node-de-1"} {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fmt.Fprint(w, "exit="+tag) }))
				defer server.Close()
				marker := `"tag": "` + tag + `", "protocol": "freedom", "settings":{`
				config = strings.Replace(config, marker, marker+`"redirect":"`+server.Listener.Addr().String()+`",`, 1)
			}
			old := masterConfigPath
			masterConfigPath = t.TempDir() + "/config.json"
			t.Cleanup(func() { masterConfigPath = old })
			must(os.WriteFile(masterConfigPath, []byte(config), 0600))
			start := func() (*afProc, *Controller) {
				t.Helper()
				p := afStartXray(t, bin, masterConfigPath, assets, addr)
				xc, err := xray.Dial(addr)
				must(err)
				t.Cleanup(func() { xc.Close() })
				return p, NewController(s, xc)
			}
			p, c := start()
			check := func(domain, want string) {
				t.Helper()
				route, err := c.xray.TestRoutingContext(ctx, &cmd.RoutingContext{InboundTag: "vless-in", User: user, TargetPort: 443, Network: xnet.Network_TCP, TargetDomain: domain})
				must(err)
				if got := route.GetOutboundTag(); got != want {
					t.Fatalf("%s: %s want %s", domain, got, want)
				}
				before := hits.Load()
				b, err := afVlessFetchDomain(t, port, domain, 443, []byte("GET / HTTP/1.1\r\nHost: "+domain+"\r\nConnection: close\r\n\r\n"))
				if want == "blackhole" {
					if hits.Load() != before || len(b) != 0 {
						t.Fatalf("%s reached an exit", domain)
					}
				} else if err != nil || !strings.HasSuffix(string(b), "exit="+want) || hits.Load() != before+1 {
					t.Fatalf("%s wrong exit %q: %v", domain, b, err)
				}
			}
			must(c.SyncRulesChecked(ctx))
			check("youtube.com", "node-de-1")
			_, err := s.DB().Exec(`UPDATE nodes SET health='down' WHERE id!='node-nl-1'`)
			must(err)
			must(c.SyncRulesChecked(ctx))
			check("youtube.com", "blackhole")
			n, err := c.bal.FailoverNode(ctx, "node-de-1", nil)
			must(err)
			if n != 1 {
				t.Fatal(n)
			}
			check("youtube.com", "node-nl-1")
			check("forced.ru", "node-nl-1")
			must(s.SetNodeHealth("node-nl-1", "down", 3))
			n, err = c.bal.FailoverNode(ctx, "node-nl-1", nil)
			must(err)
			if n != 0 {
				t.Fatal(n)
			}
			for i := range 2 {
				if i == 1 {
					c.xray.Close()
					p.stop()
					if out, e := afRunTest(t, bin, masterConfigPath, assets); e != nil {
						t.Fatal(out, e)
					}
					_, c = start()
				}
				if missing, e := c.RulesMissingChecked(ctx); e != nil || missing {
					t.Fatal(missing, e)
				}
				checkNode(t, s, user, "DE", "node-nl-1")
				check("youtube.com", "blackhole")
				check("forced.ru", "blackhole")
				check("blocked.ru", "blackhole")
				check("site.ru", "direct")
				check("allowed.test", "direct")
				if mode == "antifilter" {
					check("unlisted.test", "direct")
				} else {
					check("unlisted.test", "blackhole")
				}
			}
			must(c.ReconcileBilling(ctx))
			must(s.SetNodeHealth("node-nl-1", "alive", 0))
			must(c.ReconcileBilling(ctx))
			check("youtube.com", "node-nl-1")
		})
	}
}

func TestOutageFailoverWithoutPublishedAssignment(t *testing.T) {
	s, c, rpc := batchFixture(t)
	ctx := t.Context()
	batchClient(t, s, "a", "DE", "node-de-1")
	if err := s.SetNodeHealth("node-de-1", "down", 3); err != nil {
		t.Fatal(err)
	}
	c.xray.Routing = unreadableRouting{&r09FailAdd{RoutingServiceClient: rpc}}
	if _, err := c.bal.FailoverNode(ctx, "node-de-1", nil); err == nil {
		t.Fatal("accepted offline core")
	}
	checkNode(t, s, "a", "DE", "node-de-1")
	data := mustRead(t, masterConfigPath)
	if !strings.Contains(data, "node-deny-rest") || !strings.Contains(data, "ru-domain") {
		t.Fatal("lost safety policy when the reserve could not be published")
	}
	c.xray.Routing = rpc
	if err := c.ReconcileBilling(ctx); err != nil {
		t.Fatal(err)
	}
	checkNode(t, s, "a", "DE", "node-de-2")
	if got := baseRoute(t, c.xray, "a"); got != "node-de-2" {
		t.Fatal(got)
	}
}

func TestOutageEarlyDirect(t *testing.T) {
	s, c, _ := batchFixture(t)
	ctx := t.Context()
	writeTestBlockedFiles(t, os.Getenv("xray.location.asset"))
	if err := s.SetRoutingMode("antifilter"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAntifilterState(antifilterStateForTest("xkit-blocked.dat", 1)); err != nil {
		t.Fatal(err)
	}
	batchClient(t, s, "a", "DE", "node-de-1")
	if _, err := s.DB().Exec(`UPDATE nodes SET health='down'`); err != nil {
		t.Fatal(err)
	}
	r09Config(t, `{"rules":[{"port":"0-65535","outboundTag":"direct"},{"ruleTag":"api","inboundTag":["api-in"],"outboundTag":"api"}]}`)
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	if got := afRouteBlocked(t, c.xray, "a"); got != "blackhole" {
		t.Fatalf("fallback masked guard: %s", got)
	}
	snap, err := readRoutingSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	rules := snap.Rule
	rules[0], rules[len(rules)-1] = rules[len(rules)-1], rules[0]
	if err := c.xray.ReplaceRules(ctx, rules, nil); err != nil {
		t.Fatal(err)
	}
	if drift, err := c.RulesMissingChecked(ctx); err != nil || !drift {
		t.Fatalf("shadowed guard: drift=%v err=%v", drift, err)
	}
}
