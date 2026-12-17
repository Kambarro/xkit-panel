package balancer

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/subscription"
	routercmd "github.com/xtls/xray-core/app/router/command"
	xnet "github.com/xtls/xray-core/common/net"
	"testing"
)

func TestSoloClientLive(t *testing.T) {
	writeTestGeoFiles(t)
	links := []string{"vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?security=reality&sni=vpn.example.com&pbk=key&sid=sid#test"}
	base := routing.SoloBase(routing.BaseRules{DirectSites: []string{"domain:owner.test"}})
	rules := routing.XrayRules(base.DirectSites, nil, nil, base.DirectIP, nil, nil)
	_, rules = subscription.PrependOwner(subscription.AntifilterRules{ProxySites: []string{"domain:override.ru"}}, nil, rules)
	var cfg struct{ Routing json.RawMessage }
	if err := json.Unmarshal([]byte(subscription.SoloXray(links, rules, false, routing.DNSConfig{})), &cfg); err != nil {
		t.Fatal(err)
	}
	xc := startXrayAPI(t, string(cfg.Routing))
	for _, tc := range []struct {
		domain string
		ip     []byte
		port   uint32
		want   string
	}{
		{"override.ru", nil, 443, "test"}, {"example-ru.test", nil, 443, "direct"}, {"owner.test", nil, 443, "direct"}, {"vk.com", nil, 443, "direct"}, {"example.ru", nil, 443, "direct"}, {"", []byte{188, 72, 96, 10}, 443, "direct"}, {"", []byte{10, 77, 0, 8}, 443, "direct"}, {"", []byte{192, 0, 2, 9}, 22, "test"}, {"", []byte{192, 0, 2, 9}, 443, "test"}} {
		req := &routercmd.RoutingContext{InboundTag: "socks", TargetDomain: tc.domain, TargetPort: tc.port, Network: xnet.Network_TCP}
		if tc.ip != nil {
			req.TargetIPs = [][]byte{tc.ip}
		}
		resp, err := xc.Routing.TestRoute(t.Context(), &routercmd.TestRouteRequest{RoutingContext: req})
		if err != nil || resp.GetOutboundTag() != tc.want {
			t.Errorf("%+v got %s: %v", tc, resp.GetOutboundTag(), err)
		}
	}
}
