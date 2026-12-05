package xray

import (
	"testing"

	router "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
)

func TestIsCatchAllRulePolicy(t *testing.T) {
	fullPort := func() *xnet.PortList { return &xnet.PortList{Range: []*xnet.PortRange{{From: 0, To: 65535}}} }
	for _, tc := range []struct {
		name string
		rule *router.RoutingRule
		want bool
	}{
		{"nil", nil, false}, {"empty", &router.RoutingRule{}, false},
		{"port-all", &router.RoutingRule{PortList: fullPort()}, true},
		{"tcp-udp", &router.RoutingRule{Networks: []xnet.Network{xnet.Network_TCP, xnet.Network_UDP}}, true},
		{"tcp-only-fallback", &router.RoutingRule{Networks: []xnet.Network{xnet.Network_TCP}}, true},
		{"udp-only-fallback", &router.RoutingRule{Networks: []xnet.Network{xnet.Network_UDP}}, true},
		{"partial-port", &router.RoutingRule{PortList: &xnet.PortList{Range: []*xnet.PortRange{{From: 443, To: 443}}}}, false},
		{"network-with-partial-port", &router.RoutingRule{Networks: []xnet.Network{xnet.Network_TCP}, PortList: &xnet.PortList{Range: []*xnet.PortRange{{From: 443, To: 443}}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsCatchAllRule(tc.rule); got != tc.want {
				t.Fatalf("catch-all=%v want%v", got, tc.want)
			}
		})
	}
	restricted := map[string]func(*router.RoutingRule){
		"user":           func(r *router.RoutingRule) { r.UserEmail = []string{"review"} },
		"inbound":        func(r *router.RoutingRule) { r.InboundTag = []string{"survey"} },
		"domain":         func(r *router.RoutingRule) { r.Domain = []*geodata.DomainRule{{}} },
		"destination-ip": func(r *router.RoutingRule) { r.Ip = []*geodata.IPRule{{}} },
		"source-ip":      func(r *router.RoutingRule) { r.SourceIp = []*geodata.IPRule{{}} },
		"source-port":    func(r *router.RoutingRule) { r.SourcePortList = fullPort() },
		"protocol":       func(r *router.RoutingRule) { r.Protocol = []string{"tls"} },
		"attributes":     func(r *router.RoutingRule) { r.Attributes = map[string]string{"a": "b"} },
		"local-ip":       func(r *router.RoutingRule) { r.LocalIp = []*geodata.IPRule{{}} },
		"local-port":     func(r *router.RoutingRule) { r.LocalPortList = fullPort() },
		"vless-route":    func(r *router.RoutingRule) { r.VlessRouteList = fullPort() },
		"process":        func(r *router.RoutingRule) { r.Process = []string{"review"} },
		"local-os":       func(r *router.RoutingRule) { r.LocalOs = []string{"linux"} },
	}
	for name, restrict := range restricted {
		t.Run("restricted-"+name, func(t *testing.T) {
			for _, r := range []*router.RoutingRule{{PortList: fullPort()}, {Networks: []xnet.Network{xnet.Network_TCP, xnet.Network_UDP}}} {
				restrict(r)
				if IsCatchAllRule(r) {
					t.Fatal("restricted policy rule must retain precedence, not be treated as fallback")
				}
			}
		})
	}
}
