package subscription

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/routing"
)

func TestDefaultDNSAllFormats(t *testing.T) {
	outputs := map[string]string{
		"clash":           ClashYAMLRouting(nil, nil),
		"singbox":         SingboxJSON(nil),
		"xray":            XrayJSONRouting(nil, nil),
		"antifilter-xray": XrayJSONAntifilter(nil, nil, AntifilterRules{}, ""),
	}
	for format, raw := range outputs {
		if !strings.Contains(raw, "https://dns.adguard-dns.com/dns-query") {
			t.Errorf("%s: AdGuard domestic DNS missing", format)
		}
		if strings.Contains(raw, "dns.yandex") || strings.Contains(raw, "77.88.8.8") {
			t.Errorf("%s: old Yandex DNS remains", format)
		}
	}
}

func TestCustomDNSAllFormats(t *testing.T) {
	custom := routing.DNSConfig{
		Domestic: "https://domestic.example/dns-query",
		Remote:   []string{"https://remote.example/dns-query", "9.9.9.9"},
	}
	outputs := map[string]string{
		"clash":              ClashYAMLRouting(nil, nil, custom),
		"singbox":            SingboxJSON(nil, custom),
		"xray":               XrayJSONRouting(nil, nil, custom),
		"antifilter-clash":   ClashYAMLAntifilter(nil, nil, AntifilterRules{}, "", custom),
		"antifilter-singbox": SingboxJSONAntifilter(nil, AntifilterRules{}, "", custom),
		"antifilter-xray":    XrayJSONAntifilter(nil, nil, AntifilterRules{}, "", custom),
	}
	for format, raw := range outputs {
		if !strings.Contains(raw, custom.Domestic) || !strings.Contains(raw, custom.Remote[0]) {
			t.Errorf("%s: custom DNS not applied", format)
		}
		if strings.Contains(raw, defaultDNSTestMarker) || strings.Contains(raw, "dns.yandex") {
			t.Errorf("%s: default/old DNS leaked into custom output", format)
		}
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(outputs["singbox"]), &cfg); err != nil {
		t.Fatal(err)
	}
	servers := cfg["dns"].(map[string]any)["servers"].([]any)
	local := servers[1].(map[string]any)
	if local["address"] != custom.Domestic || local["detour"] != "direct" {
		t.Errorf("sing-box domestic server = %#v", local)
	}
}

const defaultDNSTestMarker = "https://dns.adguard-dns.com/dns-query"
