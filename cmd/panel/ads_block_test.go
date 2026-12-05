package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/subscription"
)

func TestSubscriptionAdsBlockFormats(t *testing.T) {
	clashExtra, xrayExtra := adsBlockExtras(2)
	clash := subscription.ClashYAMLRouting(nil, clashExtra)
	ads := strings.Index(clash, "GEOSITE,category-ads-all,REJECT")
	match := strings.Index(clash, "MATCH,PROXY")
	if ads < 0 || match < 0 || ads > match {
		t.Fatalf("clash ad-block order:\n%s", clash)
	}
	for _, want := range []string{"GEOSITE,win-spy,REJECT", "DOMAIN-SUFFIX,mc.yandex.ru,REJECT"} {
		if !strings.Contains(clash, want) {
			t.Errorf("clash missing %s", want)
		}
	}
	raw := subscription.XrayJSONRouting(nil, xrayExtra)
	var cfg map[string]any
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	rules := cfg["routing"].(map[string]any)["rules"].([]any)
	first := rules[0].(map[string]any)
	if first["outboundTag"] != "block" {
		t.Fatalf("xray first rule=%#v", first)
	}
	if !strings.Contains(raw, "geosite:category-ads-all") || !strings.Contains(raw, "domain:mc.yandex.ru") {
		t.Fatal("xray ad-block domains missing")
	}
}

func TestSubscriptionAdsBlockZeroAndFirstLevel(t *testing.T) {
	for _, level := range []int{0, 1} {
		clashExtra, xrayExtra := adsBlockExtras(level)
		outputs := map[string]string{
			"clash":   subscription.ClashYAMLRouting(nil, clashExtra),
			"singbox": subscription.SingboxJSONAdsBlock(nil, level),
			"xray":    subscription.XrayJSONRouting(nil, xrayExtra),
		}
		for format, raw := range outputs {
			hasAds := strings.Contains(raw, "category-ads")
			if level == 0 && hasAds {
				t.Errorf("%s: ads emitted at level 0", format)
			}
			if level == 1 && !hasAds {
				t.Errorf("%s: ads missing at level 1", format)
			}
			if level < 2 && strings.Contains(raw, "win-spy") {
				t.Errorf("%s: trackers emitted at level %d", format, level)
			}
		}
	}
}
