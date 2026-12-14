package subscription

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/routing"
	"strings"
	"testing"
)

func TestOwnerBlockFormats(t *testing.T) {
	owner := routing.AlwaysRules{BlockTorrent: true, BlockDomains: []string{"deny.example"}, BlockIPs: []string{"192.0.2.0/24"}, DirectDomains: []string{"deny.example"}}
	ar := AntifilterFromAlways(owner)
	ar.BlockedDomains = []string{"via.example"}
	ls := []string{afTestLink}
	dns := routing.DefaultDNS()
	for _, af := range []*AntifilterRules{nil, &ar} {
		for _, prefix := range []string{"incy", "happ"} {
			link := IncyPolicy
			if prefix == "happ" {
				link = HappPolicy
			}
			cfg := decodeRoutingDeeplink(t, link("qa", routing.BaseRules{}, owner, 0, dns, af), prefix+"://routing/onadd/")
			b, _ := json.Marshal(cfg)
			if !strings.Contains(string(b), `"BlockSites":["domain:deny.example"`) || !strings.Contains(string(b), `"BlockIp":["192.0.2.0/24"`) || !strings.HasPrefix(cfg["RouteOrder"].(string), "block-") {
				t.Errorf("%s missing owner block af=%t", prefix, af != nil)
			}
		}
		c, x := PrependOwner(ar, nil, nil)
		clash := ClashYAMLRouting(ls, c)
		xr := XrayJSONProfiles(ls, x)
		sb := SingboxOwner(ls, ar, 0)
		if af != nil {
			clash = ClashYAMLAntifilter(ls, nil, ar, "")
			xr = XrayJSONAntifilterProfiles(ls, nil, ar, "")
			sb = SingboxJSONAntifilter(ls, ar, "")
		}
		if !strings.Contains(clash, "DOMAIN-SUFFIX,deny.example,REJECT") || !strings.Contains(clash, "IP-CIDR,192.0.2.0/24,REJECT") {
			t.Error("clash missing block")
		}
		var cfg struct {
			Routing struct {
				Rules []struct {
					Protocol, Domain, IP []string
					OutboundTag          string
				}
			}
			Inbounds []struct{ Sniffing struct{ Enabled bool } }
		}
		if e := json.Unmarshal([]byte(xr), &cfg); e != nil {
			t.Fatal(e)
		}
		torrent, domain, ip := false, false, false
		for _, r := range cfg.Routing.Rules {
			if len(r.Protocol) > 0 && r.Protocol[0] == "bittorrent" {
				if r.OutboundTag != "block" {
					t.Error("torrent direct remains")
				}
				torrent = true
			}
			if len(r.Domain) > 0 && r.Domain[0] == "domain:deny.example" && !domain {
				domain = r.OutboundTag == "block"
			}
			if len(r.IP) > 0 && r.IP[0] == "192.0.2.0/24" {
				ip = r.OutboundTag == "block"
			}
		}
		if !torrent || !domain || !ip || !cfg.Inbounds[0].Sniffing.Enabled {
			t.Error("xray incomplete")
		}
		var sc struct {
			Route struct {
				Rules []struct {
					Domain   []string `json:"domain_suffix"`
					IP       []string `json:"ip_cidr"`
					Outbound string
				}
			}
		}
		if e := json.Unmarshal([]byte(sb), &sc); e != nil {
			t.Fatal(e)
		}
		domain, ip = false, false
		for _, r := range sc.Route.Rules {
			if r.Outbound == "block" {
				if len(r.Domain) > 0 && r.Domain[0] == "deny.example" {
					domain = true
				}
				if len(r.IP) > 0 && r.IP[0] == "192.0.2.0/24" {
					ip = true
				}
			}
		}
		if !ip || !domain {
			t.Error("singbox incomplete")
		}
	}
}
