package routing

import "testing"

func TestAdsBlockDomainsPresets(t *testing.T) {
	if got := AdsBlockDomains(0); len(got) != 0 {
		t.Fatalf("off preset = %#v", got)
	}
	one := AdsBlockDomains(1)
	if len(one) != 1 || one[0] != "geosite:category-ads-all" {
		t.Fatalf("ads preset = %#v", one)
	}
	two := AdsBlockDomains(2)
	want := map[string]bool{
		"geosite:category-ads-all":    false,
		"geosite:win-spy":             false,
		"domain:google-analytics.com": false,
		"domain:mc.yandex.ru":         false,
	}
	for _, domain := range two {
		if _, ok := want[domain]; ok {
			want[domain] = true
		}
	}
	for domain, found := range want {
		if !found {
			t.Errorf("level 2 missing %s: %#v", domain, two)
		}
	}
}

func TestMergedRulesLeavesAdsToPreset(t *testing.T) {
	base := BaseRules{BlockSites: []string{"geosite:category-ads", "domain:stun.l.google.com"}}
	custom := CustomRules{BlockSites: []string{"geosite:win-spy", "domain:custom-block.example"}}
	_, _, block, _, _, _ := MergedRulesBase("custom", custom, base)
	for _, token := range []string{"geosite:category-ads", "geosite:category-ads-all", "geosite:win-spy"} {
		for _, got := range block {
			if got == token {
				t.Errorf("managed ads token %s leaked into base rules: %v", token, block)
			}
		}
	}
	for _, want := range []string{"domain:stun.l.google.com", "domain:custom-block.example"} {
		found := false
		for _, got := range block {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("non-ads rule %s lost: %v", want, block)
		}
	}
}
