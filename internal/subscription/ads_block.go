package subscription

import (
	"strings"

	"github.com/kambarro/xkit-panel/internal/routing"
)

// SingboxJSONAdsBlock — sing-box с фиксированным per-client пресетом блокировки.
func SingboxJSONAdsBlock(links []string, level int, dnsArgs ...routing.DNSConfig) string {
	return singboxApplyAdsBlock(SingboxJSON(links, dnsArgs...), level)
}

// SingboxJSONAntifilterAdsBlock ставит рекламу после ручных правил и до автоматических.
func SingboxJSONAntifilterAdsBlock(links []string, ar AntifilterRules, providerBaseURL string, level int, dnsArgs ...routing.DNSConfig) string {
	return singboxAntifilter(links, ar, providerBaseURL, level, dnsArgs...)
}

func singboxAdsRules(level int) ([]any, []any) {
	var rules, sets, suffixes, exact []any
	for _, token := range routing.AdsBlockDomains(level) {
		switch {
		case strings.HasPrefix(token, "geosite:"):
			for _, code := range strings.Split(strings.TrimPrefix(token, "geosite:"), ",") {
				tag := "geosite-" + code
				rules = append(rules, map[string]any{"rule_set": tag, "outbound": "block"})
				sets = append(sets, map[string]any{"tag": tag, "type": "remote", "format": "binary",
					"url":             "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@sing/geo/geosite/" + code + ".srs",
					"download_detour": "direct"})
			}
		case strings.HasPrefix(token, "domain:"):
			suffixes = append(suffixes, strings.TrimPrefix(token, "domain:"))
		default:
			exact = append(exact, token)
		}
	}
	if len(suffixes) > 0 {
		rules = append(rules, map[string]any{"domain_suffix": suffixes, "outbound": "block"})
	}
	if len(exact) > 0 {
		rules = append(rules, map[string]any{"domain": exact, "outbound": "block"})
	}
	return rules, sets
}

func singboxApplyAdsBlock(raw string, level int) string {
	if level <= 0 {
		return raw
	}
	var cfg map[string]any
	if jsonUnmarshal(raw, &cfg) != nil {
		return raw
	}
	rt, _ := cfg["route"].(map[string]any)
	if rt == nil {
		return raw
	}
	rules, sets := singboxAdsRules(level)
	current, _ := rt["rules"].([]any)
	rt["rules"] = append(rules, current...)
	currentSets, _ := rt["rule_set"].([]any)
	rt["rule_set"] = append(currentSets, sets...)
	cfg["route"] = rt
	return jsonMarshalIndent(cfg)
}
