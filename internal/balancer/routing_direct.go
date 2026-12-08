package balancer

import "github.com/kambarro/xkit-panel/internal/routing"



var ruDomains = []string{
	"geosite:category-ru", "domain:.ru", "domain:.su", "domain:.xn--p1ai",
	"full:2ip.io", // 2ip.ru can redirect to 2ip.io/ru/ to display the exit IP.
}

// directPolicy is the only definition of direct destination rules for the master.
// The strict AWG view keeps the same RU exceptions when the pool is unavailable.
func directPolicy(mode string, hasNodes bool, datFile string, always routing.AlwaysRules, strict bool) []map[string]any {
	var rules []map[string]any
	add := func(tag, field string, values []string) {
		if len(values) != 0 {
			rules = append(rules, map[string]any{"type": "field", "ruleTag": tag, "outboundTag": "direct", field: values})
		}
	}
	domains, ips := always.DirectTokens()
	add("always-direct-ip", "ip", ips)
	add("always-direct-domain", "domain", domains)
	if strict || (hasNodes && (mode == "ru-direct" || (mode == "antifilter" && datFile != ""))) {
		ips := routing.RUDirectIPs()
		if mode != "ru-direct" {
			// антифильтр: private не нужен, но RU-пробелы geoip — обязательны
			ips = append([]string{"geoip:ru"}, routing.RUAdditionalCIDRs...)
		}
		add("ru-ip", "ip", ips)
		add("ru-domain", "domain", ruDomains)
	}
	return rules
}
