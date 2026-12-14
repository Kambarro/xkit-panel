package routing

// RUSites lists individual domains and categories. Each format adds its own suffix syntax.
func RUSites() []string {
	return []string{
		"geosite:category-ru",
		"domain:tbank.ru", "domain:tinkoff.ru", "domain:sberbank.ru", "domain:vtb.ru",
		"domain:alfabank.ru", "domain:otpbank.ru", "domain:nspk.ru", "domain:sbrf.ru",
		"domain:gosuslugi.ru", "domain:gov.ru", "domain:nalog.ru", "domain:mos.ru",
		"domain:vk.com", "domain:vk.ru", "domain:vkuser.net", "domain:vk.me", "domain:ok.ru",
		"domain:yandex.ru", "domain:yandex.net", "domain:yandex.com", "domain:ya.ru", "domain:yastatic.net",
		"domain:ozon.ru", "domain:wildberries.ru", "domain:wb.ru", "domain:avito.ru",
		"domain:mail.ru", "domain:dzen.ru", "domain:rutube.ru", "domain:kinopoisk.ru",
		"domain:2gis.ru", "domain:hh.ru", "domain:drom.ru", "domain:auto.ru",
		"domain:magnit.ru", "domain:5ka.ru", "domain:perekrestok.ru", "domain:lemanapro.ru",
		"domain:megamarket.ru", "domain:lamoda.ru", "domain:detmir.ru",
		"domain:rzd.ru", "domain:aeroflot.ru", "domain:tutu.ru", "domain:ostrovok.ru",
		"domain:cdek.ru", "domain:pochta.ru", "domain:mts.ru", "domain:megafon.ru", "domain:beeline.ru",
		"domain:ivi.ru", "domain:gismeteo.ru", "domain:rambler.ru",
	}
}

// SoloBase keeps the tunnel as the default. Only listed destinations bypass it.
func SoloBase(base BaseRules) BaseRules {
	base.DirectSites = appendUniq(append([]string(nil), rulesOrDefault(base.DirectSites, DefaultDirectSites)...), RUSites())
	base.DirectSites = appendUniq(base.DirectSites, []string{"domain:ru", "domain:su", "domain:xn--p1ai"})
	base.DirectIP = appendUniq(append([]string(nil), base.DirectIP...), RUDirectIPs())
	return base
}
