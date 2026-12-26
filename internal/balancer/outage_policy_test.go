package balancer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/xray"
	cmd "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

func TestOutageGuardConditions(t *testing.T) {
	for tag, target := range map[string]string{"node-deny-af-domain": "youtube.com", "node-deny-af-ip": "9.9.9.9", "node-deny-proxy-domain": "forced.ru", "node-deny-proxy-ip": "10.77.0.5"} {
		t.Run(tag, func(t *testing.T) {
			s, c, rpc := batchFixture(t)
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			batchClient(t, s, "a", "DE", "node-de-1")
			assets := os.Getenv("xray.location.asset")
			writeTestBlockedFiles(t, assets)
			// The first member of a set can be exempt from the guard.
			sites, err := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "RU-BLOCKED", Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "site.ru"}, {Type: geodata.Domain_Domain, Value: "youtube.com"}}}}})
			must(err)
			must(os.WriteFile(filepath.Join(assets, "geosite-ru-only.dat"), sites, 0600))
			ips, err := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "XKIT-BLOCKED", Cidr: []*geodata.CIDR{{Ip: []byte{10, 77, 0, 0}, Prefix: 24}, {Ip: []byte{9, 9, 9, 0}, Prefix: 24}}}}})
			must(err)
			must(os.WriteFile(filepath.Join(assets, "xkit-blocked.dat"), ips, 0600))
			must(s.SetRoutingMode("antifilter"))
			must(s.SetAntifilterState(antifilterStateForTest("xkit-blocked.dat", 1)))
			must(s.SetAlwaysRules(routing.AlwaysRules{DirectDomains: []string{"allowed.ru"}, ProxyDomains: []string{"allowed.ru", "forced.ru"}, ProxyIPs: []string{"10.77.0.5/32"}}))
			_, err = s.DB().Exec(`UPDATE nodes SET health='down'`)
			must(err)
			must(c.SyncRulesChecked(ctx))
			if missing, err := c.RulesMissingChecked(ctx); err != nil || missing {
				t.Fatalf("false drift: %v %v", missing, err)
			}
			stale := func() {
				snap, err := readRoutingSnapshot()
				must(err)
				wrong, err := xray.ParseRoutingConfig(`{"rules":[{"domain":["full:obsolete.test"],"outboundTag":"blackhole"}]}`)
				must(err)
				for i, r := range snap.Rule {
					if r.GetRuleTag() == tag {
						wrong.Rule[0].RuleTag = tag
						snap.Rule[i] = wrong.Rule[0]
					}
				}
				must(c.xray.ReplaceRules(ctx, snap.Rule, nil))
			}
			stale()
			check := func(domain, want string) {
				t.Helper()
				tr, err := c.TraceMaster(ctx, "a", domain)
				must(err)
				if tr.Live != want {
					t.Errorf("%s got %s want %s", domain, tr.Live, want)
				}
			}
			check(target, "direct")
			if missing, err := c.RulesMissingChecked(ctx); err != nil || !missing {
				t.Errorf("same-tag drift missed: %v %v", missing, err)
			}
			must(c.ReconcileBilling(ctx))
			check(target, "blackhole")
			check("site.ru", "direct")
			check("allowed.ru", "direct")
			rpc.afterApply = stale
			if err := c.SyncRulesChecked(ctx); err == nil {
				t.Error("accepted stale deny after publication")
			}
			check(target, "blackhole")
		})
	}
}

type unavailableGuardProbe struct{ cmd.RoutingServiceClient }

func (unavailableGuardProbe) TestRoute(context.Context, *cmd.TestRouteRequest, ...grpc.CallOption) (*cmd.RoutingContext, error) {
	return nil, errors.New("no receipt")
}

func TestOutageReinstallUnverifiableGuard(t *testing.T) {
	s, c, rpc := batchFixture(t)
	ctx := t.Context()
	if _, err := s.DB().Exec(`UPDATE nodes SET health='down'`); err != nil {
		t.Fatal(err)
	}
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	c.xray.Routing = unavailableGuardProbe{rpc}
	before := rpc.calls
	if err := c.ReconcileBilling(ctx); err == nil || rpc.calls != before+1 {
		t.Errorf("not reinstalled or falsely confirmed: err=%v writes=%d", err, rpc.calls-before)
	}
	c.xray.Routing = rpc
	if got := baseRoute(t, c.xray, "new"); got != "blackhole" {
		t.Fatal(got)
	}
}

func TestOutageForeignBlocks(t *testing.T) {
	s, c, _ := batchFixture(t)
	ctx := t.Context()
	batchClient(t, s, "a", "DE", "node-de-1")
	r09Config(t, `{"rules":[
		{"ruleTag":"custom-deny","domain":["domain:blocked.ru"],"outboundTag":"blackhole"},
		{"port":"0-65535","outboundTag":"direct"},
		{"ruleTag":"api","inboundTag":["api-in"],"outboundTag":"api"},
		{"domain":["domain:blocked.test"],"outboundTag":"blackhole"},
		{"ruleTag":"deny-default","port":"0-65535","outboundTag":"blackhole"}
	]}`)
	if err := s.SetAlwaysRules(routing.AlwaysRules{DirectDomains: []string{"blocked.ru"}, ProxyDomains: []string{"blocked.test"}}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"node-de-1", "blackhole"} {
		if want == "blackhole" {
			if _, err := s.DB().Exec(`UPDATE nodes SET health='down'`); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.SyncRulesChecked(ctx); err != nil {
			t.Fatal(err)
		}
		for domain, target := range map[string]string{"blocked.ru": "blackhole", "blocked.test": "blackhole", "site.ru": "direct", "ordinary.test": want} {
			tr, err := c.TraceMaster(ctx, "a", domain)
			if err != nil || tr.Live != target || tr.Saved != target {
				t.Errorf("%s: live=%s disk=%s want=%s err=%v", domain, tr.Live, tr.Saved, target, err)
			}
		}
	}
}
