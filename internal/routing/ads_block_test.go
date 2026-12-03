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
