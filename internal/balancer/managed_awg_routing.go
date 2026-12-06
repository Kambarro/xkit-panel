package balancer

import (
	"encoding/json"
	"strings"

	"github.com/kambarro/xkit-panel/internal/xray"
	router "github.com/xtls/xray-core/app/router"
)

const ruIP = "geoip:ru"

var ruDomains = []string{"geosite:category-ru", "domain:.ru", "domain:.su", "domain:.xn--p1ai"}

func isManagedAWGRule(tag string) bool { return strings.HasPrefix(tag, xray.ManagedAWGRulePrefix) }

// The opt-in AWG inbound is a strict split: explicit direct routes, then the
// existing sticky assignment, then deny. It never inherits a legacy fallback.
func (in *routingInputs) withManagedAWGPolicy(pb []*router.RoutingRule, raw, assigned []any) ([]*router.RoutingRule, []any, error) {
	var policy []any
	add := func(name, target string, fields map[string]any) {
		if fields == nil {
			fields = make(map[string]any)
		}
		fields["type"] = "field"
		fields["ruleTag"] = xray.ManagedAWGRulePrefix + name
		fields["inboundTag"] = []string{xray.ManagedAWGInboundTag}
		fields["outboundTag"] = target
		policy = append(policy, fields)
	}
	for i, rule := range pb {
		if strings.HasPrefix(rule.GetRuleTag(), "ads:") {
			r := raw[i].(map[string]any)
			add(rule.GetRuleTag(), "blackhole", map[string]any{"user": r["user"], "domain": r["domain"]})
		}
	}
	// An AWG client supplies the real IP. Unverified HTTP Host / TLS SNI
	// must not select direct for an unrelated IP. Only IP policy is eligible.
	_, ips := in.always.DirectTokens()
	add("ru-ip", "direct", map[string]any{"ip": append([]string{ruIP}, ips...)})
	policy = append(policy, assigned...)
	add("deny", "blackhole", nil)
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
