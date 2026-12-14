package subscription

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestOwnerRegular(t *testing.T) {
	links := []string{"vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?security=reality&sni=vpn.example.com&pbk=key&sid=sid#test"}
	ar := AntifilterRules{ProxySites: []string{"domain:manual.ru", "geosite:category-ads-all"}}
	clash, xray := PrependOwner(ar, []string{"DOMAIN-SUFFIX,ads.test,REJECT"}, []map[string]any{{"outboundTag": "block"}})
	if !strings.Contains(clash[0], "manual.ru") || xray[0]["outboundTag"] == "block" {
		t.Fatal("wrong owner priority")
	}
	raw := SingboxOwner(links, ar, 1)
	var cfg struct {
		Route struct {
			Rules []json.RawMessage
			Sets  []json.RawMessage `json:"rule_set"`
		}
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Route.Sets) != 1 || len(cfg.Route.Rules) < 3 || !strings.Contains(string(cfg.Route.Rules[1]), "manual.ru") {
		t.Fatal("duplicate set or missing manual rule")
	}
}

func TestOwnerFirstAF(t *testing.T) {
	links := []string{"vless://b831381d-6324-4d53-ad4f-8cda48b30811@vpn.example.com:443?security=reality&sni=vpn.example.com&pbk=key&sid=sid#test"}
	ar := AntifilterRules{ProxySites: []string{"domain:manual.ru"}}
	clash := ClashYAMLAntifilter(links, []string{"DOMAIN-SUFFIX,ads.test,REJECT"}, ar, "")
	_, rules, _ := strings.Cut(clash, "\nrules:\n")
	if i, j := strings.Index(rules, "manual.ru"), strings.Index(rules, "ads.test"); i < 0 || j <= i {
		t.Errorf("Clash owner=%d ads=%d", i, j)
	}
	for name, raw := range map[string]string{"route": SingboxJSONAntifilterAdsBlock(links, ar, "", 1), "routing": XrayJSONAntifilter(links, []map[string]any{{"type": "field", "domain": []string{"domain:ads.test"}, "outboundTag": "block"}}, ar, "")} {
		var root map[string]json.RawMessage
		if e := json.Unmarshal([]byte(raw), &root); e != nil {
			t.Fatal(e)
		}
		var r struct{ Rules json.RawMessage }
		if e := json.Unmarshal(root[name], &r); e != nil {
			t.Fatal(e)
		}
		v := string(r.Rules)
		owner := strings.Index(v, "manual.ru")
		ad := strings.Index(v, "ads.test")
		if name == "route" {
			ad = strings.Index(v, "geosite-category-ads-all")
		}
		if owner < 0 || ad <= owner {
			t.Errorf("%s owner=%d ads=%d", name, owner, ad)
		}
	}
}
