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
