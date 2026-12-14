package subscription

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestXrayRoutingRejectsConditionlessRules(t *testing.T) {
	bad := map[string]any{"outboundTag": "direct"}
	for name, raw := range map[string]string{
		"routing":    XrayJSONRouting([]string{testVlessReality}, []map[string]any{bad}),
		"profiles":   XrayJSONProfiles([]string{testVlessReality}, []map[string]any{bad}),
		"antifilter": XrayJSONAntifilter([]string{testVlessReality}, []map[string]any{bad}, AntifilterRules{}, ""),
	} {
		var cfg map[string]any
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		rules := cfg["routing"].(map[string]any)["rules"].([]any)
		for i, value := range rules {
			rule := value.(map[string]any)
			if !testXrayRuleHasCondition(rule) {
				t.Errorf("%s: rule %d has no conditions: %#v", name, i, rule)
			}
		}
		last := rules[len(rules)-1].(map[string]any)
		if last["network"] != "tcp,udp" {
			t.Errorf("%s: explicit catch-all must use network tcp,udp: %#v", name, last)
		}
		if name == "antifilter" && last["outboundTag"] != "direct" {
			t.Errorf("antifilter catch-all must be direct: %#v", last)
		}
		if name != "antifilter" && last["outboundTag"] != "Reality" {
			t.Errorf("ru-direct catch-all must be proxy: %#v", last)
		}
	}
}

func TestClashRoutingRejectsPrematureCatchAll(t *testing.T) {
	plain := ClashYAMLRouting([]string{testVlessReality}, []string{"MATCH,DIRECT"})
	if strings.Contains(plain, "MATCH,DIRECT") || !strings.HasSuffix(plain, "  - MATCH,PROXY\n") {
		t.Fatalf("plain clash must end only with MATCH,PROXY:\n%s", plain)
	}
	af := ClashYAMLAntifilter([]string{testVlessReality}, []string{"MATCH,PROXY"}, AntifilterRules{}, "")
	if strings.Contains(af, "MATCH,PROXY") || !strings.HasSuffix(af, "  - MATCH,DIRECT\n") {
		t.Fatalf("antifilter clash must end only with MATCH,DIRECT:\n%s", af)
	}
}

func testXrayRuleHasCondition(rule map[string]any) bool {
	for _, key := range []string{"domain", "ip", "network", "port", "user", "protocol", "inboundTag"} {
		value, ok := rule[key]
		if !ok || value == nil || value == "" {
			continue
		}
		switch items := value.(type) {
		case []any:
			if len(items) > 0 {
				return true
			}
		case []string:
			if len(items) > 0 {
				return true
			}
		default:
			return true
		}
	}
	return false
}
