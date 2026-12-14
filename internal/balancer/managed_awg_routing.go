package balancer

import (
	"encoding/json"
	"maps"
	"strings"

	"github.com/kambarro/xkit-panel/internal/xray"
	router "github.com/xtls/xray-core/app/router"
)

func isManagedAWGRule(tag string) bool { return strings.HasPrefix(tag, xray.ManagedAWGRulePrefix) }

func scopeManagedAWG(rule map[string]any) map[string]any {
	r := maps.Clone(rule)
	r["ruleTag"] = xray.ManagedAWGRulePrefix + r["ruleTag"].(string)
	r["inboundTag"] = []string{xray.ManagedAWGInboundTag}
	if r["domain"] != nil && r["outboundTag"] == "direct" {
		// Only the bridge can mark a connection whose original IP was verified
		// against its TLS/QUIC server name; an arbitrary SNI must not select direct.
		// Domain-based blocks do not open a direct route and need no such mark.
		r["sourceIP"] = []string{xray.ManagedAWGVerifiedSource.String() + "/32"}
	}
	return r
}

// The opt-in AWG inbound evaluates explicit direct routes, per-user ad blocks,
// sticky assignments, then deny. It never inherits a legacy fallback.
func (in *routingInputs) withManagedAWGPolicy(pb []*router.RoutingRule, raw, assigned []any) ([]*router.RoutingRule, []any, error) {
	var policy []any
	for _, r := range directPolicy(in.mode, in.hasNodes, in.datFile, in.always, true) {
		policy = append(policy, scopeManagedAWG(r))
	}
	for i, rule := range pb {
		if rank := policyRank(rule.GetRuleTag()); rank == 1 || rank == 2 {
			policy = append(policy, scopeManagedAWG(raw[i].(map[string]any)))
		}
	}
	orderPolicy(policy)
	policy = append(policy, assigned...)
	policy = append(policy, scopeManagedAWG(map[string]any{"type": "field", "ruleTag": "deny", "outboundTag": "blackhole"}))
	body, err := json.Marshal(map[string]any{"rules": policy})
	if err != nil {
		return nil, nil, err
	}
	parsed, err := xray.ParseRoutingConfig(string(body))
	if err != nil {
		return nil, nil, err
	}
	return append(parsed.Rule, pb...), append(policy, raw...), nil
}
