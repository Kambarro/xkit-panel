package subscription

import (
	"slices"

	"github.com/kambarro/xkit-panel/internal/routing"
)

// HappPolicy serves the public page and both administrator previews.
func HappPolicy(name string, base routing.BaseRules, owner routing.AlwaysRules, ads int, dns routing.DNSConfig, af *AntifilterRules) string {
	return groupedLink(name, base, owner, ads, dns, af, false)
}
func IncyPolicy(name string, base routing.BaseRules, owner routing.AlwaysRules, ads int, dns routing.DNSConfig, af *AntifilterRules) string {
	// Do not rely solely on the device's category-ru database. Expand only
	// the standard list, before applying explicit owner exceptions.
	if af == nil && (len(base.DirectSites) == 0 || slices.Equal(base.DirectSites, routing.DefaultDirectSites)) {
		sites := slices.Clone(routing.DefaultDirectSites)
		for _, d := range routing.RUSites() {
			if !slices.Contains(sites, d) {
				sites = append(sites, d)
			}
		}
		base.DirectSites = sites
	}
	return groupedLink(name, base, owner, ads, dns, af, true)
}
func (af *AntifilterRules) linkGroups(owner routing.AlwaysRules, ads int, domains []string) (proxy, blocks, blockIP []string) {
	// GlobalProxy=false requires blocked domains after owner proxy rules.
	proxy = domains
	if len(af.ProxySites) > 0 {
		proxy = slices.Concat(af.ProxySites, domains)
	}
	blocks, blockIP = owner.BlockTokens()
	blocks = append(blocks, routing.GroupedAds(ads, af.DirectSites, af.ProxySites)...)
	return proxy, blocks, blockIP
}

func groupedLink(name string, base routing.BaseRules, owner routing.AlwaysRules, ads int, dns routing.DNSConfig, af *AntifilterRules, incy bool) string {
	encode := routing.HappDeeplink
	if af != nil {
		encode = routing.AntifilterHappDeeplink
		if incy {
			encode = routing.AntifilterIncyDeeplink
		}
		proxy, blocks, blockIP := af.linkGroups(owner, ads, routing.DomainTokens(af.BlockedDomains))
		return encode(name, af.DirectSites, proxy, blocks, af.DirectIP, af.ProxyIP, blockIP, dns)
	}
	if incy {
		encode = routing.IncyDeeplink
	}
	g := routing.GroupedPolicy(base, owner, ads)
	return encode(name, g.DirectSites, g.ProxySites, g.BlockSites, g.DirectIP, g.ProxyIP, g.BlockIP, dns)
}
