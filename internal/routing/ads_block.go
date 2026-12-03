package routing

// AdsBlockDomains — фиксированные пресеты без free-form правил.
func AdsBlockDomains(level int) []string {
	if level <= 0 {
		return nil
	}
	domains := []string{"geosite:category-ads-all"}
	if level > 1 {
		domains = append(domains,
			"geosite:win-spy",
			"domain:google-analytics.com", "domain:googletagmanager.com",
			"domain:mc.yandex.ru", "domain:metrica.yandex.ru",
			"domain:hotjar.com", "domain:mixpanel.com", "domain:amplitude.com",
		)
	}
	return domains
}
