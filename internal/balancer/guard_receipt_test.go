package balancer

import (
	"fmt"
	"os"
	"testing"

	"github.com/kambarro/xkit-panel/internal/xray"
)

func TestOutageGuardInvalidPrefix(t *testing.T) {
	const rules = `{"rules":[
		{"ip":["9.9.9.0/32"],"outboundTag":"direct"},
		{"ruleTag":"node-deny-proxy-ip","ip":["9.9.9.0/24"],"outboundTag":"blackhole"}
	]}`
	xc := startXrayAPI(t, rules)
	want, err := xray.ParseRoutingConfig(rules)
	if err != nil {
		t.Fatal(err)
	}
	want.Rule[1].Ip[0].GetCustom().Cidr.Prefix = 33
	if _, err := guardRouteDrift(t.Context(), xc, "client", want.Rule); err == nil {
		t.Fatal("accepted unverifiable CIDR behind direct exception")
	}
	want.Rule[1].Ip = nil
	if _, err := guardRouteDrift(t.Context(), xc, "client", want.Rule); err == nil {
		t.Fatal("accepted IP guard without any probe")
	}
}

func TestOutageGuardCIDR(t *testing.T) {
	writeTestGeoFiles(t)
	writeTestBlockedFiles(t, os.Getenv("xray.location.asset"))
	for _, tc := range []struct {
		name, tag, target, direct string
		covered                   bool
	}{
		{"proxy", "node-deny-proxy-ip", "9.9.9.0/24", `"9.9.9.0/32"`, false},
		{"antifilter", "node-deny-af-ip", "ext:xkit-blocked.dat:xkit-blocked", `"9.9.9.0/32"`, false},
		{"middle-only", "node-deny-proxy-ip", "9.9.9.0/24", `"9.9.9.0/26","9.9.9.192/26","9.9.9.0/25","9.9.9.128/27"`, false},
		{"ipv6", "node-deny-proxy-ip", "2001:db8::/32", `"2001:db8::/33","2001:db8:c000::/34"`, false},
		{"covered", "node-deny-proxy-ip", "9.9.9.0/24", `"9.9.9.128/25","9.9.9.0/25"`, true},
		{"inverted-covered", "node-deny-proxy-ip", "9.9.9.0/24", `"!8.8.8.0/24"`, true},
		{"inverted-gap", "node-deny-proxy-ip", "9.9.9.0/24", `"!9.9.9.8/32"`, false},
		{"ipv6-end", "node-deny-proxy-ip", "ffff:ffff:ffff:ffff::/64", `"ffff:ffff:ffff:ffff::/64"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := func(target string) string {
				return fmt.Sprintf(`{"rules":[
					{"ip":[%s],"outboundTag":"direct"},
					{"ruleTag":%q,"ip":[%q],"outboundTag":"blackhole"},
					{"port":"0-65535","outboundTag":"direct"}
				]}`, tc.direct, tc.tag, target)
			}
			xc := startXrayAPI(t, rules("8.8.8.0/24"))
			want, err := xray.ParseRoutingConfig(rules(tc.target))
			if err != nil {
				t.Fatal(err)
			}
			ctx := t.Context()
			if drift, err := guardRouteDrift(ctx, xc, "client", want.Rule); err != nil || drift != !tc.covered {
				t.Errorf("stale live deny: drift=%v, covered=%v, err=%v", drift, tc.covered, err)
			}
			if err := xc.ReplaceRules(ctx, want.Rule, nil); err != nil {
				t.Fatal(err)
			}
			if drift, err := guardRouteDrift(ctx, xc, "client", want.Rule); err != nil || drift {
				t.Errorf("current live deny: drift=%v, err=%v", drift, err)
			}
		})
	}
}
