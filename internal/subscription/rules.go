package subscription

import (
	"reflect"
	"strings"
)

// filterXrayRules — последняя линия защиты клиентской подписки от пустых правил.
func filterXrayRules(rules []any) []any {
	out := make([]any, 0, len(rules))
	for _, value := range rules {
		rule, ok := value.(map[string]any)
		if ok && xrayRuleHasCondition(rule) {
			out = append(out, rule)
		}
	}
	return out
}

func xrayRuleHasCondition(rule map[string]any) bool {
	for _, key := range []string{
		"domain", "ip", "network", "port", "user", "protocol",
		"inboundTag", "sourceIP", "sourcePort",
	} {
		value, ok := rule[key]
		if !ok || value == nil {
			continue
		}
		v := reflect.ValueOf(value)
		switch v.Kind() {
		case reflect.String:
			if v.Len() > 0 {
				return true
			}
		case reflect.Array, reflect.Slice, reflect.Map:
			if v.Len() > 0 {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// filterClashRules — MATCH разрешён только явным последним правилом генератора.
func filterClashRules(rules []string) []string {
	out := make([]string, 0, len(rules))
	for _, rule := range rules {
		rule = strings.TrimSpace(rule)
		if rule != "" && !strings.HasPrefix(rule, "MATCH,") {
			out = append(out, rule)
		}
	}
	return out
}
