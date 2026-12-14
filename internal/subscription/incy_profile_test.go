package subscription

import (
	"encoding/base64"
	"github.com/kambarro/xkit-panel/internal/routing"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestIncyDefaultImport(t *testing.T) {
	if f, page := DetectFormat("INCY/1.0/android", "text/html", ""); f != "raw" || page {
		t.Fatal(f, page)
	}
	for _, mode := range []string{"ru-direct", "solo", "antifilter"} {
		t.Run(mode, func(t *testing.T) {
			base := routing.BaseRules{}
			var af *AntifilterRules
			if mode == "solo" {
				base = routing.SoloBase(base)
			}
			if mode == "antifilter" {
				af = &AntifilterRules{BlockedDomains: []string{"blocked.example"}}
			}
			dns := routing.DefaultDNS()
			links := []string{afTestLink, testVlessReality}
			for _, level := range []int{0, 1, 2, 0} {
				line := IncyPolicy("XKIT Семья", base, routing.AlwaysRules{}, level, dns, af)
				raw, err := base64.StdEncoding.DecodeString(Subscription(append(slices.Clone(links), line)))
				if err != nil {
					t.Fatal(err)
				}
				rows := strings.Split(string(raw), "\n")
				if len(rows) != 3 || !slices.Equal(rows[:2], links) {
					t.Fatal("profile loss")
				}
				cfg := decodeRoutingDeeplink(t, rows[2], "incy://routing/onadd/")
				if cfg["DomesticDNSDomain"] != dns.Domestic || cfg["RemoteDNSDomain"] != dns.Remote[0] || cfg["DomesticDNSIP"] != "77.88.8.8" || cfg["RemoteDNSIP"] != "1.1.1.1" {
					t.Fatal("DNS drift")
				}
				has := func(k, s string) bool { v, _ := cfg[k].([]any); return slices.Contains(v, any(s)) }
				if has("BlockSites", "geosite:category-ads-all") != (level != 0) || has("BlockSites", "domain:mc.yandex.ru") != (level == 2) {
					t.Fatalf("ads level %d", level)
				}
				if af != nil {
					if cfg["GlobalProxy"] != "false" || !has("ProxySites", "domain:blocked.example") {
						t.Fatal("inversion lost")
					}
					continue
				}
				if cfg["GlobalProxy"] != "true" || cfg["ProxySites"] != nil || cfg["ProxyIp"] != nil {
					t.Fatal("unintended split")
				}
				for _, d := range routing.RUSites() {
					if !has("DirectSites", d) {
						t.Fatalf("missing explicit %s", d)
					}
				}
			}
		})
	}
}
func TestIncyOwnerNetwork(t *testing.T) {
	ar := routing.AlwaysRules{DirectIPs: []string{"2001:db8::/64"}, ProxyIPs: []string{"188.72.96.0/19"}}
	line := IncyPolicy("test", routing.BaseRules{}, ar, 0, routing.DefaultDNS(), nil)
	cfg := decodeRoutingDeeplink(t, line, "incy://routing/onadd/")
	ips := cfg["DirectIp"].([]any)
	if !slices.Contains(ips, any("2001:db8::/64")) || slices.Contains(ips, any("188.72.96.0/19")) || cfg["ProxyIp"] != nil {
		t.Fatal(ips)
	}
}
func TestIncySubnetHole(t *testing.T) {
	ar := routing.AlwaysRules{ProxyIPs: []string{"188.72.96.0/24"}, DirectIPs: []string{"188.72.96.7/32"}}
	line := IncyPolicy("test", routing.BaseRules{}, ar, 0, routing.DefaultDNS(), nil)
	cfg := decodeRoutingDeeplink(t, line, "incy://routing/onadd/")
	ips := cfg["DirectIp"].([]any)
	for addr, want := range map[string]bool{"188.72.96.7": true, "188.72.96.8": false, "188.72.97.7": true, "188.72.127.255": true, "188.72.128.0": false} {
		found := false
		for _, v := range ips {
			if p, e := netip.ParsePrefix(v.(string)); e == nil && p.Contains(netip.MustParseAddr(addr)) {
				found = true
			}
		}
		if found != want {
			t.Fatal(addr, ips)
		}
	}
}
func TestIncyCustomBaseAndProxy(t *testing.T) {
	for _, base := range []routing.BaseRules{{DirectSites: []string{"domain:custom.example"}}, {}} {
		line := IncyPolicy("test", base, routing.AlwaysRules{ProxyDomains: []string{"vk.com"}}, 0, routing.DefaultDNS(), nil)
		cfg := decodeRoutingDeeplink(t, line, "incy://routing/onadd/")
		sites := cfg["DirectSites"].([]any)
		if slices.Contains(sites, any("domain:vk.com")) {
			t.Error("manual exception lost")
		}
		if len(base.DirectSites) > 0 && len(sites) != 1 {
			t.Error("custom list expanded")
		}
	}
}
