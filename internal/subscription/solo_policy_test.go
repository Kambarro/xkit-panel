package subscription

import (
	"encoding/base64"
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/routing"
	"strings"
	"testing"
)

func TestSoloFormats(t *testing.T) {
	links := []string{"vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?security=reality&sni=vpn.example.com&pbk=key&sid=sid#test"}
	base := routing.SoloBase(routing.BaseRules{DirectSites: []string{"domain:owner.test"}})
	d, p, b, di, pi, bi := routing.MergedRulesBase("default", routing.CustomRules{}, base)
	clash := ClashYAMLRouting(links, routing.ClashRules(d, p, b, di, pi, bi))
	if !strings.HasSuffix(strings.TrimSpace(clash), "MATCH,PROXY") {
		t.Fatal("Clash lost tunnel default")
	}
	sb := SingboxSolo(links, AntifilterRules{}, base, 0)
	var profile struct {
		Route struct {
			Final string
			Rules json.RawMessage
			Sets  json.RawMessage `json:"rule_set"`
		}
	}
	if err := json.Unmarshal([]byte(sb), &profile); err != nil || profile.Route.Final != "select" {
		t.Fatal("sing-box lost tunnel default", err)
	}
	for _, tag := range []string{"geosite-category-ru", "geoip-ru"} {
		if !strings.Contains(string(profile.Route.Rules), tag) || !strings.Contains(string(profile.Route.Sets), tag) {
			t.Error(tag)
		}
	}
	x := SoloXray(links, routing.XrayRules(d, p, b, di, pi, bi), true, routing.DNSConfig{})
	if strings.Contains(x, `"bittorrent"`) || strings.Contains(x, `"port": "22"`) {
		t.Fatal("non-RU bypass")
	}
	outputs := map[string]string{"clash": clash, "singbox": string(profile.Route.Rules), "xray": x}
	for name, link := range map[string]string{"happ": HappPolicy("test", base, routing.AlwaysRules{}, 0, routing.DNSConfig{}, nil), "incy": routing.IncyDeeplink("test", d, p, b, di, pi, bi)} {
		_, payload, _ := strings.Cut(link, "/onadd/")
		raw, err := base64.RawURLEncoding.DecodeString(payload)
		if err != nil {
			t.Fatal(err)
		}
		var cfg struct{ GlobalProxy string }
		if json.Unmarshal(raw, &cfg) != nil || cfg.GlobalProxy != "true" {
			t.Fatal(name, "lost tunnel default")
		}
		outputs[name] = string(raw)
	}
	for name, body := range outputs {
		for _, term := range []string{"owner.test", "category-ru", "vk.com", "188.72.96.0/19"} {
			if !strings.Contains(strings.ToLower(body), term) {
				t.Error(name, term)
			}
		}
	}
}
