package subscription

import (
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v2"
)

func TestSubscriptionRoutingValidAllFormats(t *testing.T) {
	links := []string{testVlessReality}
	badXray := map[string]any{"type": "field", "outboundTag": "direct"}
	af := AntifilterRules{
		DirectSites:    []string{"domain:direct.example"},
		ProxySites:     []string{"domain:proxy.example"},
		DirectIP:       []string{"192.0.2.0/24"},
		ProxyIP:        []string{"198.51.100.0/24"},
		BlockedDomains: []string{"blocked.example"},
	}
	xrayCases := map[string]struct {
		raw      string
		catchTag string
	}{
		"xray-json/ru-direct":           {XrayJSONRouting(links, []map[string]any{badXray}), "Reality"},
		"xray-json/ru-direct-profiles":  {XrayJSONProfiles(links, []map[string]any{badXray}), "Reality"},
		"xray-json/antifilter":          {XrayJSONAntifilter(links, []map[string]any{badXray}, af, ""), "direct"},
		"xray-json/antifilter-profiles": {XrayJSONAntifilterProfiles(links, []map[string]any{badXray}, af, ""), "direct"},
	}
	for name, tc := range xrayCases {
		t.Run(name, func(t *testing.T) {
			var cfg map[string]any
			if err := json.Unmarshal([]byte(tc.raw), &cfg); err != nil {
				t.Fatalf("JSON не парсится: %v", err)
			}
			assertValidXrayRouting(t, cfg, tc.catchTag)
		})
	}

	clashCases := map[string]struct{ raw, final string }{
		"clash/ru-direct":  {ClashYAMLRouting(links, []string{"DOMAIN-SUFFIX,custom.example,PROXY", "MATCH,DIRECT"}), "MATCH,PROXY"},
		"clash/antifilter": {ClashYAMLAntifilter(links, []string{"DOMAIN-SUFFIX,custom.example,DIRECT", "MATCH,PROXY"}, af, "https://panel.example/antifilter"), "MATCH,DIRECT"},
	}
	for name, tc := range clashCases {
		t.Run(name, func(t *testing.T) { assertValidClashRouting(t, tc.raw, tc.final) })
	}

	singboxCases := map[string]struct{ raw, final string }{
		"sing-box/ru-direct":  {SingboxJSON(links), "select"},
		"sing-box/antifilter": {SingboxJSONAntifilter(links, af, "https://panel.example/antifilter"), "direct"},
	}
	for name, tc := range singboxCases {
		t.Run(name, func(t *testing.T) { assertValidSingboxRouting(t, tc.raw, tc.final) })
	}
}

func assertValidXrayRouting(t *testing.T, cfg map[string]any, catchTag string) {
	t.Helper()
	rt, ok := cfg["routing"].(map[string]any)
	if !ok {
		t.Fatal("нет routing")
	}
	rules, ok := rt["rules"].([]any)
	if !ok || len(rules) == 0 {
		t.Fatalf("routing.rules пуст: %#v", rt["rules"])
	}
	for i, value := range rules {
		rule, ok := value.(map[string]any)
		if !ok {
			t.Fatalf("rule %d не объект: %#v", i, value)
		}
		if !testXrayRuleHasCondition(rule) {
			t.Errorf("rule %d без условий: %#v", i, rule)
		}
		if testXrayCatchAll(rule) && i != len(rules)-1 {
			t.Errorf("catch-all rule %d не последний: %#v", i, rule)
		}
	}
	last := rules[len(rules)-1].(map[string]any)
	if !testXrayCatchAll(last) {
		t.Errorf("последнее правило не catch-all network=tcp,udp: %#v", last)
	}
	tag, _ := last["outboundTag"].(string)
	if tag == "" {
		tag, _ = last["balancerTag"].(string)
	}
	if tag != catchTag {
		t.Errorf("catch-all target=%q, want %q", tag, catchTag)
	}
}

func testXrayCatchAll(rule map[string]any) bool {
	if rule["network"] != "tcp,udp" {
		return false
	}
	for _, key := range []string{"domain", "ip", "port", "user", "protocol", "inboundTag", "sourceIP", "sourcePort"} {
		if value, ok := rule[key]; ok && value != nil && value != "" {
			return false
		}
	}
	return true
}

func assertValidClashRouting(t *testing.T, raw, final string) {
	t.Helper()
	var cfg struct {
		Rules []string `yaml:"rules"`
	}
	if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("YAML не парсится: %v", err)
	}
	if len(cfg.Rules) == 0 {
		t.Fatal("rules пуст")
	}
	for i, rule := range cfg.Rules {
		parts := strings.Split(rule, ",")
		if parts[0] == "MATCH" {
			if i != len(cfg.Rules)-1 {
				t.Errorf("MATCH rule %d не последний: %q", i, rule)
			}
			continue
		}
		if len(parts) < 3 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			t.Errorf("rule %d без условий: %q", i, rule)
		}
	}
	if cfg.Rules[len(cfg.Rules)-1] != final {
		t.Errorf("final rule=%q, want %q", cfg.Rules[len(cfg.Rules)-1], final)
	}
}

func assertValidSingboxRouting(t *testing.T, raw, final string) {
	t.Helper()
	var cfg map[string]any
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("JSON не парсится: %v", err)
	}
	rt, ok := cfg["route"].(map[string]any)
	if !ok {
		t.Fatal("нет route")
	}
	rules, ok := rt["rules"].([]any)
	if !ok || len(rules) == 0 {
		t.Fatalf("route.rules пуст: %#v", rt["rules"])
	}
	for i, value := range rules {
		rule, ok := value.(map[string]any)
		if !ok {
			t.Fatalf("rule %d не объект: %#v", i, value)
		}
		if !testSingboxRuleHasCondition(rule) {
			t.Errorf("rule %d без условий: %#v", i, rule)
		}
	}
	if got := rt["final"]; got != final {
		t.Errorf("route.final=%#v, want %q", got, final)
	}
}

func testSingboxRuleHasCondition(rule map[string]any) bool {
	for _, key := range []string{
		"domain", "domain_suffix", "domain_keyword", "domain_regex",
		"ip_cidr", "source_ip_cidr", "network", "port", "source_port",
		"protocol", "rule_set", "inbound", "ip_is_private",
	} {
		value, ok := rule[key]
		if !ok || value == nil || value == "" || value == false {
			continue
		}
		switch items := value.(type) {
		case []any:
			if len(items) > 0 {
				return true
			}
		default:
			return true
		}
	}
	return false
}
