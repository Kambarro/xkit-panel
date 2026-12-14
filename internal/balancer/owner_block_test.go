package balancer

import (
	"github.com/kambarro/xkit-panel/internal/xray"
	routercmd "github.com/xtls/xray-core/app/router/command"
	xnet "github.com/xtls/xray-core/common/net"
	"os"
	"path/filepath"
	"testing"
)

func TestOwnerBlockLive(t *testing.T) {
	dir := writeTestGeoFiles(t)
	writeTestBlockedFiles(t, dir)
	st := testStore(t)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	cfg, e := st.GetAWGServer()
	must(e)
	cfg.Managed = true
	must(st.SaveAWGServer(*cfg))
	const email = "client@example.com"
	must(st.UpsertClient(testClient(email, "NL", 2)))
	must(st.SetAssignment(storeAssignment(email, "NL", "node-nl-1")))
	must(st.SetAntifilterState(antifilterStateForTest("xkit-blocked.dat", 1)))
	const base = `{"rules":[{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}`
	xc := startXrayAPI(t, base)
	old := masterConfigPath
	masterConfigPath = filepath.Join(t.TempDir(), "config.json")
	t.Cleanup(func() { masterConfigPath = old })
	must(os.WriteFile(masterConfigPath, []byte(`{"routing":`+base+`}`), 0600))
	c := NewController(st, xc)
	for _, mode := range []string{"ru-direct", "antifilter", "solo"} {
		must(st.SetRoutingMode(mode))
		must(st.SetSetting("always_rules", `{"direct_domains":["allow.ru"],"block_domains":["blocked.allow.ru"],"block_ips":["188.72.96.0/24"],"block_torrent":true}`))
		must(c.SyncRulesChecked(t.Context()))
		if c.RulesMissing(t.Context()) {
			t.Fatal("false drift")
		}
		for _, inbound := range []string{"vless-reality", xray.ManagedAWGInboundTag} {
			for _, r := range []*routercmd.RoutingContext{{TargetDomain: "sub.blocked.allow.ru"}, {TargetIPs: [][]byte{{188, 72, 96, 7}}}, {Protocol: "bittorrent", TargetDomain: "allow.ru"}} {
				r.Network = xnet.Network_TCP
				r.User = email
				r.InboundTag = inbound
				r.TargetPort = 443
				result, err := xc.TestRoutingContext(t.Context(), r)
				must(err)
				if result.GetOutboundTag() != "blackhole" {
					t.Errorf("%s %s %v -> %s", mode, inbound, r, result.GetOutboundTag())
				}
			}
		}
		must(st.SetSetting("always_rules", `{`))
		if c.SyncRulesChecked(t.Context()) == nil {
			t.Fatal("corruption disabled block")
		}
		must(st.SetSetting("always_rules", `{}`))
		if !c.RulesMissing(t.Context()) {
			t.Error("stale block undetected")
		}
		must(c.SyncRulesChecked(t.Context()))
		r, err := xc.TestRoutingContext(t.Context(), &routercmd.RoutingContext{Network: xnet.Network_TCP, User: email, InboundTag: "vless-reality", TargetPort: 443, TargetDomain: "sub.blocked.allow.ru", Protocol: "bittorrent"})
		must(err)
		if r.GetOutboundTag() != "direct" {
			t.Fatal(r)
		}
	}
}
