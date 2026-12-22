package subscription

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/routing"
	"slices"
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

func TestBlockCategoriesLinks(t *testing.T) {
	owner := routing.AlwaysRules{
		BlockCategories:  []string{"geosite:telegram", "geoip:ru", "geosite:google", "geoip:telegram"},
		BlockDomains:     []string{"deny.example"},
		BlockIPs:         []string{"192.0.2.0/24"},
		DirectCategories: []string{"geosite:telegram"},
		ProxyCategories:  []string{"geoip:ru"},
	}
	dns := routing.DefaultDNS()
	for _, mode := range []string{"ru-direct", "solo", "antifilter"} {
		var base routing.BaseRules
		var af *AntifilterRules
		switch mode {
		case "solo":
			base = routing.SoloBase(base)
		case "antifilter":
			ar := AntifilterFromAlways(owner)
			ar.BlockedDomains = []string{"via.example"}
			af = &ar
		}
		incy := IncyPolicy("test", base, owner, 2, dns, af)
		if af != nil {
			links := []string{afTestLink}
			if string(IncyAntifilterBody(links, "test", owner, 2, dns, af)) != Subscription([]string{afTestLink, incy}) {
				t.Error("INCY bulk differs from standalone policy")
			}
		}
		for prefix, link := range map[string]string{"incy": incy, "happ": HappPolicy("test", base, owner, 2, dns, af)} {
			cfg := decodeRoutingDeeplink(t, link, prefix+"://routing/onadd/")
			if !strings.HasPrefix(cfg["RouteOrder"].(string), "block-") {
				t.Errorf("%s %s: allow before block", mode, prefix)
			}
			for key, want := range map[string][]string{
				"BlockSites": {"geosite:telegram,google", "domain:deny.example", "geosite:category-ads-all"},
				"BlockIp":    {"geoip:ru,telegram", "192.0.2.0/24"},
			} {
				got, _ := cfg[key].([]any)
				for _, token := range want {
					if !slices.Contains(got, any(token)) {
						t.Errorf("%s %s %s: missing %s", mode, prefix, key, token)
					}
				}
			}
		}
	}
}

func TestBlockCategoriesFormats(t *testing.T) {
	owner := routing.AlwaysRules{
		BlockCategories:  []string{"geosite:telegram", "geoip:ru", "geosite:category-ru", "geoip:telegram"},
		DirectCategories: []string{"geosite:telegram"},
		ProxyCategories:  []string{"geoip:ru", "geoip:private"},
	}
	ar := AntifilterFromAlways(owner)
	ar.BlockedDomains = []string{"via.example"}
	links := []string{"vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:8443?encryption=none&security=tls&sni=test.local&type=ws#NODE"}
	const provider = "https://example.test/antifilter"
	for _, mode := range []string{"ru-direct", "solo", "antifilter"} {
		c, x := PrependOwner(ar, nil, nil)
		clash := ClashYAMLRouting(links, c)
		var xr, sb string
		switch mode {
		case "ru-direct":
			xr = XrayJSONRouting(links, x)
			sb = SingboxOwner(links, ar, 1)
		case "solo":
			xr = SoloXray(links, x, false, routing.DefaultDNS())
			sb = SingboxSolo(links, ar, routing.SoloBase(routing.BaseRules{}), 1)
		case "antifilter":
			clash = ClashYAMLAntifilter(links, nil, ar, provider)
			xr = XrayJSONAntifilterProfiles(links, nil, ar, provider)
			sb = SingboxJSONAntifilterAdsBlock(links, ar, provider, 1)
		}
		t.Run(mode+"/xray-config", func(t *testing.T) {
			bin := findXrayBinary(t)
			if bin == "" {
				t.Skip("XKIT_XRAY_BIN not found")
			}
			if _, err := runTestSub(t, bin, xr, writeAFClientGeoSub(t)); err != nil {
				t.Fatalf("xray run -test: %v", err)
			}
		})
		var xc struct {
			Routing struct {
				Rules []struct {
					Domain, IP  []string
					OutboundTag string
				}
			}
		}
		var sc struct {
			Route struct {
				Rules []struct {
					Set      json.RawMessage `json:"rule_set"`
					Outbound string
				}
				Sets []struct{ Tag, URL string } `json:"rule_set"`
			}
		}
		if err := json.Unmarshal([]byte(xr), &xc); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(sb), &sc); err != nil {
			t.Fatal(err)
		}
		for _, r := range xc.Routing.Rules {
			for _, token := range slices.Concat(r.Domain, r.IP) {
				if strings.HasPrefix(token, "geo") && strings.Contains(token, ",") {
					t.Errorf("%s: combined Xray category %s", mode, token)
				}
			}
		}
		for _, token := range owner.BlockCategories {
			kind, code, _ := strings.Cut(token, ":")
			prefix := strings.ToUpper(kind) + "," + code + ","
			if _, after, ok := strings.Cut(clash, prefix); !ok || !strings.HasPrefix(after, "REJECT") {
				t.Errorf("%s Clash: %s not rejected first", mode, token)
			}
			var xout, sout string
			for _, r := range xc.Routing.Rules {
				if slices.Contains(r.Domain, token) || slices.Contains(r.IP, token) {
					xout = r.OutboundTag
					break
				}
			}
			tag := kind + "-" + code
			for _, r := range sc.Route.Rules {
				if strings.Contains(string(r.Set), `"`+tag+`"`) {
					sout = r.Outbound
					break
				}
			}
			count := 0
			for _, set := range sc.Route.Sets {
				if set.Tag == tag && strings.HasSuffix(set.URL, "/"+kind+"/"+code+".srs") {
					count++
				}
			}
			if xout != "block" || sout != "block" || count != 1 {
				t.Errorf("%s %s Xray=%s sing-box=%s sets=%d", mode, token, xout, sout, count)
			}
		}
	}
}
