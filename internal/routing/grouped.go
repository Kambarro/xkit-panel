package routing

import (
	"go4.org/netipx"
	"net/netip"
	"strings"
)

// Subtract explicit network exceptions before serializing grouped rules.
// Named geoip sets stay opaque: the device owns its own database.
func excludeNetworks(tokens, exclude []string) []string {
	filtered := withoutCovered(tokens, exclude)
	var remove netipx.IPSetBuilder
	parse := func(s string) (netip.Prefix, bool) {
		if p, e := netip.ParsePrefix(s); e == nil {
			return p.Masked(), true
		}
		if a, e := netip.ParseAddr(s); e == nil && a.Zone() == "" {
			return netip.PrefixFrom(a, a.BitLen()), true
		}
		return netip.Prefix{}, false
	}
	for _, s := range exclude {
		if p, ok := parse(s); ok {
			remove.AddPrefix(p)
		}
	}
	set, err := remove.IPSet()
	if err != nil || len(set.Ranges()) == 0 {
		return filtered
	}
	var out []string
	for _, s := range filtered {
		p, ok := parse(s)
		if !ok || !set.OverlapsPrefix(p) {
			out = append(out, s)
			continue
		}
		var b netipx.IPSetBuilder
		b.AddPrefix(p)
		b.RemoveSet(set)
		rest, err := b.IPSet()
		if err != nil {
			continue
		}
		for _, q := range rest.Prefixes() {
			out = append(out, q.String())
		}
	}
	return out
}

// GroupedPolicy converts ordered owner rules to the disjoint groups a deeplink
// can express. Never remove a parent when only a subdomain is overridden.
func GroupedPolicy(base BaseRules, owner AlwaysRules, level int) BaseRules {
	d, p, b, di, pi, bi := MergedRulesBase("default", CustomRules{}, base)
	od, odi := owner.DirectTokens()
	op, opi := owner.ProxyTokens()
	return BaseRules{
		DirectSites: appendUniq(withoutCovered(d, op), od), DirectIP: appendUniq(excludeNetworks(di, opi), odi),
		ProxySites: withoutCovered(appendUniq(p, op), od), ProxyIP: excludeNetworks(appendUniq(pi, opi), odi),
		BlockSites: appendUniq(DomainTokens(owner.BlockDomains), appendUniq(GroupedAds(level, od, op), b)), BlockIP: appendUniq(excludeNetworks(bi, append(odi, opi...)), owner.BlockIPs),
	}
}

// GroupedAds only excludes entries fully covered by manual exceptions.
func GroupedAds(level int, direct, proxy []string) []string {
	return withoutCovered(AdsBlockDomains(level), direct, proxy)
}

func withoutCovered(tokens []string, groups ...[]string) []string {
	covered := map[string]bool{}
	for _, g := range groups {
		for _, token := range g {
			kind, value, ok := strings.Cut(token, ":")
			if !ok {
				continue
			}
			for _, v := range strings.Split(value, ",") {
				covered[kind+":"+v] = true
			}
		}
	}
	var out []string
	for _, token := range tokens {
		kind, value, ok := strings.Cut(token, ":")
		if !ok {
			out = append(out, token)
			continue
		}
		if kind == "domain" {
			for value != "" && !covered["domain:"+value] {
				_, value, _ = strings.Cut(value, ".")
			}
			if value == "" {
				out = append(out, token)
			}
			continue
		}
		if kind != "geosite" && kind != "geoip" {
			out = append(out, token)
			continue
		}
		var keep []string
		for _, v := range strings.Split(value, ",") {
			if !covered[kind+":"+v] {
				keep = append(keep, v)
			}
		}
		if len(keep) > 0 {
			out = append(out, kind+":"+strings.Join(keep, ","))
		}
	}
	return out
}
