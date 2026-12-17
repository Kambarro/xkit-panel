package balancer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/xray"
	routercmd "github.com/xtls/xray-core/app/router/command"
	xnet "github.com/xtls/xray-core/common/net"
)

func TestManagedAWGSyncKeepsDenyBehindAssignment(t *testing.T) {
	writeTestGeoFiles(t)
	s := testStore(t)
	cfg, err := s.GetAWGServer()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Managed = true
	if err := s.SaveAWGServer(*cfg); err != nil {
		t.Fatal(err)
	}
	const email = "awg-routing@example.invalid"
	if err := s.UpsertClient(testClient(email, "NL", 2)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAssignment(storeAssignment(email, "NL", "node-nl-1")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAlwaysRules(routing.AlwaysRules{
		DirectDomains: []string{"owner-direct.example", "safe.ads.example.invalid", "direct.override.ru"},
		ProxyDomains:  []string{"override.ru", "node.ads.example.invalid", "sub.owner-direct.example"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAdsBlock(email, 1); err != nil {
		t.Fatal(err)
	}
	// Use the reserved guard on disk, ahead of the global fallback, before the
	// panel rebuilds the assignments. Unrelated inbound rules must not move.
	const routing = `{"domainStrategy":"AsIs","rules":[
		{"type":"field","inboundTag":["test-api"],"ruleTag":"api","outboundTag":"api"},
		{"type":"field","inboundTag":["unrelated"],"ruleTag":"unrelated","outboundTag":"direct"},
		{"type":"field","port":444,"ruleTag":"manual-direct","outboundTag":"direct"},
		{"type":"field","inboundTag":["xkit-awg-managed"],"ruleTag":"xkit-awg-deny","outboundTag":"blackhole"},
		{"type":"field","network":"tcp,udp","ruleTag":"fallback","outboundTag":"direct"}
	]}`
	xc := startXrayAPI(t, routing)
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"routing":`+routing+`}`), 0600); err != nil {
		t.Fatal(err)
	}
	oldPath := masterConfigPath
	masterConfigPath = cfgPath
	t.Cleanup(func() { masterConfigPath = oldPath })
	c := NewController(s, xc)

	assertRoute := func(inbound, user, want string) {
		t.Helper()
		got, err := xc.TestRoute(t.Context(), inbound, user)
		if err != nil {
			t.Fatal(err)
		}
		if got.GetOutboundTag() != want {
			t.Fatalf("%s / %s: route %s, want %s", inbound, user, got.GetOutboundTag(), want)
		}
	}
	for range 2 {
		if err := c.SyncRulesChecked(t.Context()); err != nil {
			t.Fatal(err)
		}
		assertRoute("xkit-awg-managed", email, "node-nl-1")
		assertRoute("xkit-awg-managed", "unassigned@example.invalid", "blackhole")
		assertRoute("unrelated", "", "direct")
		assertRoute("vless-reality", "", "direct")
		// This user has an assigned node, so a blackhole result for the ad
		// domain is not the fallback deny for unassigned users.
		for _, inbound := range []string{"vless-reality", xray.ManagedAWGInboundTag} {
			for _, network := range []xnet.Network{xnet.Network_TCP, xnet.Network_UDP} {
				ad, err := xc.TestRoutingContext(t.Context(), &routercmd.RoutingContext{
					InboundTag: inbound, User: email,
					TargetDomain: "ads.example.invalid", TargetIPs: [][]byte{{50, 0, 0, 10}},
					SourceIPs: [][]byte{{127, 0, 0, 1}}, TargetPort: 443, Network: network,
				})
				if err != nil || ad.GetOutboundTag() != "blackhole" {
					t.Errorf("%s/%s: recognized ad with unverified DNS must be blocked: %v, %v", inbound, network, ad, err)
				}
			}
		}
		for _, tc := range []struct{ domain, want string }{
			{"example-ru.test", "direct"},
			{"geo-check.ru", "direct"},
			{"2ip.ru", "direct"},
			{"2ip.io", "direct"}, // the redirected IP-check page
			{"myip.ru", "direct"},
			{"2ip.io.example", "node-nl-1"},
			{"geo-check.ru.example", "node-nl-1"},
			{"owner-direct.example", "direct"},
			{"override.ru", "node-nl-1"},
			{"direct.override.ru", "direct"},
			{"sub.owner-direct.example", "direct"},
			{"safe.ads.example.invalid", "direct"},
			{"node.ads.example.invalid", "node-nl-1"},
			{"foreign.example", "node-nl-1"},
		} {
			for _, inbound := range []string{"vless-reality", xray.ManagedAWGInboundTag} {
				got, err := xc.TestRoutingContext(t.Context(), &routercmd.RoutingContext{
					InboundTag: inbound, User: email, TargetDomain: tc.domain, TargetIPs: [][]byte{{50, 0, 0, 10}},
					SourceIPs: [][]byte{xray.ManagedAWGVerifiedSource.AsSlice()}, TargetPort: 443, Network: xnet.Network_TCP,
				})
				if err != nil || got.GetOutboundTag() != tc.want {
					t.Errorf("%s / %s: got %q (%v), want %q", inbound, tc.domain, got.GetOutboundTag(), err, tc.want)
				}
			}
		}
		// Without verified domain metadata, a .ru label must not force a
		// foreign destination IP to exit through the master.
		unverified, err := xc.TestRoutingContext(t.Context(), &routercmd.RoutingContext{
			InboundTag: xray.ManagedAWGInboundTag, User: email,
			TargetDomain: "geo-check.ru", TargetIPs: [][]byte{{50, 0, 0, 10}},
			SourceIPs: [][]byte{{127, 0, 0, 1}}, TargetPort: 443, Network: xnet.Network_TCP,
		})
		if err != nil || unverified.GetOutboundTag() != "node-nl-1" {
			t.Fatalf("unverified domain selected master: %v, %v", unverified, err)
		}
		got, err := xc.TestRoutingContext(t.Context(), &routercmd.RoutingContext{
			InboundTag: xray.ManagedAWGInboundTag, User: "unassigned@example.invalid",
			Network: xnet.Network_UDP, TargetPort: 444,
		})
		if err != nil || got.GetOutboundTag() != "blackhole" {
			t.Fatalf("manual direct rule bypasses AWG guard: %v, %v", got, err)
		}
	}
	// Changing a cascade must update the scoped manual override as well as the base assignment.
	if err := s.SetAssignment(storeAssignment(email, "NL", "node-de-1")); err != nil {
		t.Fatal(err)
	}
	if err := c.SyncRulesChecked(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, inbound := range []string{"vless-reality", xray.ManagedAWGInboundTag} {
		for _, network := range []xnet.Network{xnet.Network_TCP, xnet.Network_UDP} {
			got, err := xc.TestRoutingContext(t.Context(), &routercmd.RoutingContext{InboundTag: inbound, User: email, TargetDomain: "override.ru", TargetIPs: [][]byte{{10, 77, 0, 8}}, SourceIPs: [][]byte{xray.ManagedAWGVerifiedSource.AsSlice()}, TargetPort: 443, Network: network})
			if err != nil || got.GetOutboundTag() != "node-de-1" {
				t.Errorf("reassigned %s %s: %v %v", inbound, network, got, err)
			}
		}
	}
	if c.RulesMissing(t.Context()) {
		t.Fatal("false drift after reassignment")
	}
	if _, err := s.DB().Exec(`UPDATE nodes SET enabled=0`); err != nil {
		t.Fatal(err)
	}
	c.SyncRulesNow(t.Context())
	assertRoute("xkit-awg-managed", email, "blackhole")
	assertRoute("vless-reality", email, "direct")
	ru, err := xc.TestRoutingContext(t.Context(), &routercmd.RoutingContext{
		InboundTag: xray.ManagedAWGInboundTag, User: email,
		TargetIPs: [][]byte{{10, 77, 0, 8}}, Network: xnet.Network_TCP, TargetPort: 443,
	})
	if err != nil || ru.GetOutboundTag() != "direct" {
		t.Fatalf("RU-direct disappeared with all nodes disabled: %v, %v", ru, err)
	}

	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var disk struct{ Routing json.RawMessage }
	if err := json.Unmarshal(data, &disk); err != nil {
		t.Fatal(err)
	}
	snapshot, err := xray.ParseRoutingConfig(string(disk.Routing))
	if err != nil {
		t.Fatal(err)
	}
	var guards int
	for _, r := range snapshot.Rule {
		if r.GetRuleTag() == "xkit-awg-deny" {
			guards++
			if r.GetTag() != "blackhole" || len(r.GetInboundTag()) != 1 || r.GetInboundTag()[0] != "xkit-awg-managed" {
				t.Fatalf("invalid persisted guard: %v", r)
			}
		}
	}
	if guards != 1 {
		t.Fatalf("got %d persisted guards, want 1", guards)
	}
}
