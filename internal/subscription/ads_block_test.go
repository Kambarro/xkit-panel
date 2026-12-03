package subscription

import (
	"encoding/json"
	"testing"
)

func TestSingboxAdsBlockRules(t *testing.T) {
	links := []string{"vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?security=reality&sni=vpn.example.com&pbk=key&sid=sid#test"}
	for name, raw := range map[string]string{
		"default":    SingboxJSONAdsBlock(links, 2),
		"antifilter": SingboxJSONAntifilterAdsBlock(links, AntifilterRules{}, "", 2),
	} {
		var cfg map[string]any
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		route := cfg["route"].(map[string]any)
		rules := route["rules"].([]any)
		first := rules[0].(map[string]any)
		if first["outbound"] != "block" || first["rule_set"] != "geosite-category-ads-all" {
			t.Fatalf("%s first rule = %#v", name, first)
		}
		sets := route["rule_set"].([]any)
		foundGeo := false
		for _, item := range sets {
			set := item.(map[string]any)
			if set["tag"] == "geosite-category-ads-all" && set["type"] == "remote" {
				foundGeo = true
			}
		}
		if !foundGeo {
			t.Errorf("%s: geosite rule-set not declared", name)
		}
		var encoded string
		for _, rule := range rules {
			data, _ := json.Marshal(rule)
			encoded += string(data)
		}
		if !containsAll(encoded, []string{"mc.yandex.ru", "google-analytics.com"}) {
			t.Errorf("%s: level 2 trackers missing", name)
		}
	}
}

func containsAll(s string, parts []string) bool {
	for _, part := range parts {
		found := false
		for i := 0; i+len(part) <= len(s); i++ {
			if s[i:i+len(part)] == part {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
