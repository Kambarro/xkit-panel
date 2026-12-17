package balancer

import (
	"github.com/kambarro/xkit-panel/internal/routing"
	routercmd "github.com/xtls/xray-core/app/router/command"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestOwnerOverrideLive(t *testing.T) {
	dir := writeTestGeoFiles(t)
	writeTestBlockedFiles(t, dir)
	s := testStore(t)
	if err := s.UpsertClient(testClient("client@example.com", "NL", 2)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAssignment(storeAssignment("client@example.com", "NL", "node-nl-1")); err != nil {
		t.Fatal(err)
	}
	s.SetAntifilterState(antifilterStateForTest("xkit-blocked.dat", 1))
	if err := s.SetAlwaysRules(routing.AlwaysRules{ProxyDomains: []string{"override.ru"}, DirectIPs: []string{"192.0.2.0/24", "2001:db8::/64"}, ProxyIPs: []string{"188.72.96.0/24", "192.0.2.7/32", "2001:db8:1::/64"}}); err != nil {
		t.Fatal(err)
	}
	routingJSON := `{"domainStrategy":"AsIs","rules":[
		{"type":"field","inboundTag":["api-in"],"outboundTag":"api","ruleTag":"api"},
		{"type":"field","port":"0-65535","outboundTag":"direct"}
	]}`
	// ядро стартует с базовым набором; af-правила придут через ReplaceRules
	xc := startXrayAPI(t, routingJSON)
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	os.WriteFile(cfgPath, []byte(`{"routing":`+routingJSON+`}`), 0644)
	oldPath := masterConfigPath
	masterConfigPath = cfgPath
	t.Cleanup(func() { masterConfigPath = oldPath })

	c := NewController(s, xc)
	for _, mode := range []string{"ru-direct", "antifilter", "solo", "ru-direct"} {
		if err := s.SetRoutingMode(mode); err != nil {
			t.Fatal(err)
		}
		c.SyncRulesNow(t.Context())
		checks := map[string]string{"override.ru": "node-nl-1", "ordinary.ru": "direct"}
		if mode == "solo" {
			checks = map[string]string{"override.ru": "direct", "ordinary.ru": "direct", "miss.example": "direct"}
		}
		for domain, want := range checks {
			resp, err := xc.Routing.TestRoute(t.Context(), &routercmd.TestRouteRequest{RoutingContext: &routercmd.RoutingContext{InboundTag: "vless-reality", User: "client@example.com", TargetPort: 443, TargetDomain: domain}})
			if err != nil || resp.GetOutboundTag() != want {
				t.Fatalf("%s %s got %s want %s: %v", mode, domain, resp.GetOutboundTag(), want, err)
			}
		}
		for address, want := range map[string]string{"192.0.2.7": "direct", "188.72.96.7": "node-nl-1", "188.72.97.7": "direct", "2001:db8::7": "direct", "2001:db8:1::7": "node-nl-1"} {
			if mode == "solo" {
				want = "direct"
			}
			resp, e := xc.TestRoutingContext(t.Context(), &routercmd.RoutingContext{InboundTag: "vless-reality", User: "client@example.com", TargetPort: 443, TargetIPs: [][]byte{netip.MustParseAddr(address).AsSlice()}})
			if e != nil || resp.GetOutboundTag() != want {
				t.Fatalf("%s %s got %s want %s: %v", mode, address, resp.GetOutboundTag(), want, e)
			}
		}
		if c.RulesMissing(t.Context()) {
			t.Fatalf("false drift in %s", mode)
		}
	}
}
