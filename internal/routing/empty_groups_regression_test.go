package routing

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestMergedRulesBasePerFieldFallback(t *testing.T) {
	base := BaseRules{
		DirectSites: []string{"domain:direct.example"},
		ProxyIP:     []string{"198.51.100.0/24"},
	}
	direct, proxy, block, dip, pip, bip := MergedRulesBase("default", CustomRules{}, base)
	for _, tc := range []struct {
		name string
		got  []string
		want []string
	}{
		{"direct", direct, base.DirectSites},
		{"proxy", proxy, DefaultProxySites},
		{"block", block, DefaultBlockSites},
		{"direct_ip", dip, DefaultDirectIP},
		{"proxy_ip", pip, base.ProxyIP},
		{"block_ip", bip, DefaultBlockIP},
	} {
		if !slices.Equal(tc.got, tc.want) {
			t.Errorf("%s=%v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

func TestDeeplinksOmitEmptyRuleGroups(t *testing.T) {
	empty := []string{}
	direct := []string{"domain:direct.example"}
	links := map[string]string{
		"happ": HappDeeplink("XKIT", direct, empty, empty, empty, empty, empty),
		"incy": IncyDeeplink("XKIT", direct, empty, empty, empty, empty, empty),
	}
	for format, link := range links {
		_, payload, ok := strings.Cut(link, "/onadd/")
		if !ok {
			t.Fatalf("%s: bad deeplink %q", format, link)
		}
		raw, err := base64.RawURLEncoding.DecodeString(payload)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if _, ok := cfg["DirectSites"]; !ok {
			t.Errorf("%s: nonempty DirectSites omitted", format)
		}
		for _, key := range []string{"DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp"} {
			if value, ok := cfg[key]; ok {
				t.Errorf("%s: empty group %s=%v must be omitted", format, key, value)
			}
		}
	}
}
