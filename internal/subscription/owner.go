package subscription

import "github.com/kambarro/xkit-panel/internal/routing"

// PrependOwner places explicit destinations before ads and inherited RU lists.
func PrependOwner(ar AntifilterRules, clash []string, xray []map[string]any) ([]string, []map[string]any) {
	c := clashAntifilterRules(ar.BlockSites, ar.BlockIP, "REJECT")
	c = append(c, clashAntifilterRules(ar.DirectSites, ar.DirectIP, "DIRECT")...)
	c = append(c, clashAntifilterRules(ar.ProxySites, ar.ProxyIP, "PROXY")...)
	dd, di := routing.XrayTokens(ar.DirectSites, ar.DirectIP)
	pd, pi := routing.XrayTokens(ar.ProxySites, ar.ProxyIP)
	x := append(ownerXrayBlocks(ar), routing.XrayRules(dd, pd, nil, di, pi, nil)...)
	return append(c, clash...), append(x, xray...)
}

func ownerXrayBlocks(ar AntifilterRules) []map[string]any {
	bd, bi := routing.XrayTokens(ar.BlockSites, ar.BlockIP)
	rules := routing.XrayRules(nil, nil, bd, nil, nil, bi)
	if ar.BlockTorrent {
		rules = append(rules, map[string]any{"type": "field", "protocol": []string{"bittorrent"}, "outboundTag": "block"})
	}
	return rules
}
func SingboxOwner(links []string, ar AntifilterRules, level int, dns ...routing.DNSConfig) string {
	return singboxPolicy(links, ar, AntifilterRules{}, level, dns...)
}

func SingboxSolo(links []string, ar AntifilterRules, base routing.BaseRules, level int, dns ...routing.DNSConfig) string {
	return singboxPolicy(links, ar, AntifilterRules{DirectSites: base.DirectSites, DirectIP: base.DirectIP}, level, dns...)
}

func singboxPolicy(links []string, ar, local AntifilterRules, level int, dns ...routing.DNSConfig) string {
	raw := SingboxJSONAdsBlock(links, level, dns...)
	rules := singboxAlwaysRules(ar.BlockSites, ar.BlockIP, "block")
	rules = append(rules, singboxAlwaysRules(ar.DirectSites, ar.DirectIP, "direct")...)
	rules = append(rules, singboxAlwaysRules(ar.ProxySites, ar.ProxyIP, "select")...)
	if len(rules)+len(local.DirectSites)+len(local.DirectIP) == 0 {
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
	current, _ := rt["rules"].([]any)
	rules = append(rules, current...)
	rt["rules"] = append(rules, singboxAlwaysRules(local.DirectSites, local.DirectIP, "direct")...)
	sets, _ := rt["rule_set"].([]any)
	sets = withOwnerSets(sets, local)
	if sets = withOwnerSets(sets, ar); len(sets) > 0 {
		rt["rule_set"] = sets
	}
	return jsonMarshalIndent(cfg)
}
func withOwnerSets(sets []any, ar AntifilterRules) []any {
	seen := map[string]bool{}
	for _, v := range sets {
		m, _ := v.(map[string]any)
		tag, _ := m["tag"].(string)
		seen[tag] = true
	}
	for _, v := range singboxGeoSets(ar) {
		if !seen[v.(map[string]any)["tag"].(string)] {
			sets = append(sets, v)
		}
	}
	return sets
}
