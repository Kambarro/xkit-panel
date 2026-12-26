package balancer

import (
	"github.com/kambarro/xkit-panel/internal/xray"
	"slices"
	"strings"
)

// Only rank panel-owned rules within a single inbound. Keep equal ranks stable.
func policyRank(tag string) int {
	tag = strings.TrimPrefix(tag, xray.ManagedAWGRulePrefix)
	switch {
	case strings.HasPrefix(tag, "always-block-"):
		return -1
	case strings.HasPrefix(tag, "always-direct-"):
		return 0
	case strings.HasPrefix(tag, "apd:"), strings.HasPrefix(tag, "api:"), strings.HasPrefix(tag, "budget-deny-proxy-"), strings.HasPrefix(tag, "node-deny-proxy-"):
		return 1
	case strings.HasPrefix(tag, "ads:"):
		return 2
	case tag == "ru-ip", tag == "ru-domain":
		return 3
	case tag == "af-private", tag == "deny":
		return 5
	default:
		return 4
	}
}
func orderPolicy(rules []any) {
	rank := func(v any) int { m, _ := v.(map[string]any); tag, _ := m["ruleTag"].(string); return policyRank(tag) }
	slices.SortStableFunc(rules, func(a, b any) int { return rank(a) - rank(b) })
}
