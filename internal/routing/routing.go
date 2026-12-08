package routing

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
)

// NormalizeTokenList — A-29: TrimSpace + drop пустых токенов в списках
// default/custom routing. Прежде `direct_sites:[""]` сохранялось без валидации
// и доходило до генераторов: Happ/INCY получали DirectSites:[""], Clash —
// `DOMAIN-SUFFIX,,DIRECT`, Xray-фильтр проверял длину slice, но не пустые
// элементы. Единая нормализация на API boundary + генераторы получают чистый набор.
func NormalizeTokenList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, t := range in {
		t = strings.TrimSpace(t)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

// Package routing — роутинг подписки: наш дефолт (владелец) + кастом клиента поверх.
// УРОК (владелец): клиентский роутинг НЕ обходит серверные правила мастера — он лишь
// выбирает direct/proxy/block для СВОЕГО трафика. Серверный слой владельца неприкосновенен.
// Клиент ДОПОЛНЯЕТ наш дефолт (не удаляет его фундамент). Формат Happ routing deeplink
// проверен по roscomvpn-routing (HAPP/DEFAULT.DEEPLINK = base64url(JSON)).

// DefaultRules — наш базовый роутинг (RU мимо VPN, банки РФ direct, block рекламы/шпионов).
// Основа для всех клиентов. Владелец может расширять серверными правилами (не здесь).
var DefaultDirectSites = []string{
	// RU + приватное — напрямую; всё остальное (в т.ч. западные сервисы) через VPN.
	// УРОК (владелец, 30.11.2026): западные geosite (microsoft/apple/steam/epic/riot)
	// в direct давали кривое поведение — убраны.
	"geosite:private", "geosite:category-ru",
}
var DefaultProxySites = []string{
	"geosite:google-play", "geosite:github", "geosite:youtube", "geosite:telegram",
}
var DefaultBlockSites = []string{
	// УРОК (аудит #5): STUN-домены WebRTC — block не даёт показать реальный IP
	// клиента. Happ deeplink умеет только domain/IP списки (портов/udp в формате
	// нет) — QUIC udp/443 режется в clash/singbox/xray-json генераторах.
	"domain:stun.l.google.com", "domain:stun1.l.google.com", "domain:stun2.l.google.com",
	"domain:stun3.l.google.com", "domain:stun4.l.google.com",
	"domain:stun.services.mozilla.com", "domain:stun.stunprotocol.org",
}
// RUAdditionalCIDRs — подсети РФ, которых нет в geoip.dat (проверено по базе
// 2026-12-08: geoip:ru содержит 13 244 сети, но не содержит Yandex Telecom
// 188.72.96.0/19 — из-за этого RU-трафик уходил в NL-ноду). Держим здесь,
// чтобы список переживал регенерацию конфига и обновления geoip (дубли безвредны).
var RUAdditionalCIDRs = []string{"188.72.96.0/19"}

// RUDirectIPs — единый список RU-direct IP для мастера и клиентских профилей.
func RUDirectIPs() []string {
	out := make([]string, 0, len(RUAdditionalCIDRs)+2)
	out = append(out, "geoip:ru", "geoip:private")
	return append(out, RUAdditionalCIDRs...)
}

var DefaultDirectIP = RUDirectIPs()
var DefaultProxyIP = []string{}
var DefaultBlockIP = []string{}

// CustomRules — правила клиента (дополняют дефолт).
type CustomRules struct {
	DirectSites []string `json:"direct_sites"`
	ProxySites  []string `json:"proxy_sites"`
	BlockSites  []string `json:"block_sites"`
	DirectIP    []string `json:"direct_ip"`
	ProxyIP     []string `json:"proxy_ip"`
	BlockIP     []string `json:"block_ip"`
}

// BaseRules — базовый набор владельца (редактируется админом, хранится в БД).
// Передаётся из store.DefaultRouting(). Если пуст — используется встроенный дефолт.
type BaseRules struct {
	DirectSites []string
	ProxySites  []string
	BlockSites  []string
	DirectIP    []string
	ProxyIP     []string
	BlockIP     []string
}

// MergedRules — встроенный дефолт + кастом клиента (обратная совместимость).
func MergedRules(mode string, custom CustomRules) (direct, proxy, block, dip, pip, bip []string) {
	return MergedRulesBase(mode, custom, BaseRules{})
}

// MergedRulesBase — базовый набор владельца + кастом клиента (дефолт первым = фундамент).
// Пустые поля base наследуют встроенный дефолт независимо друг от друга. Дедупликация.
func MergedRulesBase(mode string, custom CustomRules, base BaseRules) (direct, proxy, block, dip, pip, bip []string) {
	bd := rulesOrDefault(base.DirectSites, DefaultDirectSites)
	bp := rulesOrDefault(base.ProxySites, DefaultProxySites)
	bb := withoutManagedAds(rulesOrDefault(base.BlockSites, DefaultBlockSites))
	bdip := rulesOrDefault(base.DirectIP, DefaultDirectIP)
	bpip := rulesOrDefault(base.ProxyIP, DefaultProxyIP)
	bbip := rulesOrDefault(base.BlockIP, DefaultBlockIP)
	direct = append(direct, bd...)
	proxy = append(proxy, bp...)
	block = append(block, bb...)
	dip = append(dip, bdip...)
	pip = append(pip, bpip...)
	bip = append(bip, bbip...)
	// RU-пробелы geoip обязательны в любом профиле (иначе RU уходит в прокси).
	dip = appendUniq(dip, RUAdditionalCIDRs)
	if mode == "custom" {
		direct = appendUniq(direct, custom.DirectSites)
		proxy = appendUniq(proxy, custom.ProxySites)
		block = appendUniq(block, withoutManagedAds(custom.BlockSites))
		dip = appendUniq(dip, custom.DirectIP)
		pip = appendUniq(pip, custom.ProxyIP)
		bip = appendUniq(bip, custom.BlockIP)
	}
	return
}

// Рекламные токены принадлежат только per-client пресету AdsBlockDomains.
func withoutManagedAds(in []string) []string {
	out := make([]string, 0, len(in))
	for _, token := range in {
		switch token {
		case "geosite:category-ads", "geosite:category-ads-all", "geosite:win-spy":
			continue
		}
		out = append(out, token)
	}
	return out
}

func rulesOrDefault(base, fallback []string) []string {
	if len(base) > 0 {
		return base
	}
	return fallback
}

func appendUniq(base, extra []string) []string {
	seen := map[string]bool{}
	for _, s := range base {
		seen[s] = true
	}
	for _, s := range extra {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			base = append(base, s)
			seen[s] = true
		}
	}
	return base
}

// HappRoutingJSON — JSON роутинга для Happ deeplink (формат roscomvpn DEFAULT.JSON).
// GlobalProxy=true: всё через VPN кроме direct-списка. RouteOrder block-proxy-direct.
func HappRoutingJSON(name string, direct, proxy, block, dip, pip, bip []string, dnsArgs ...DNSConfig) map[string]any {
	cfg := map[string]any{
		"Name":           name,
		"GlobalProxy":    "true",
		"UseChunkFiles":  "true",
		"RouteOrder":     "block-proxy-direct",
		"DomainStrategy": "IPIfNonMatch",
	}
	putDNS(cfg, DNSOrDefault(dnsArgs))
	putRuleGroups(cfg, direct, proxy, block, dip, pip, bip)
	return cfg
}

// HappDeeplink — happ://routing/onadd/<base64url(JSON)> (формат проверен по roscomvpn).
func HappDeeplink(name string, direct, proxy, block, dip, pip, bip []string, dnsArgs ...DNSConfig) string {
	cfg := HappRoutingJSON(name, direct, proxy, block, dip, pip, bip, dnsArgs...)
	b, _ := json.Marshal(cfg)
	enc := base64.RawURLEncoding.EncodeToString(b)
	return "happ://routing/onadd/" + enc
}

// IncyRoutingJSON — slim-профиль INCY: core-поля маршрутизации и DNS из общей
// настройки панели; Happ-специфичный UseChunkFiles не передаём.
func IncyRoutingJSON(name string, direct, proxy, block, dip, pip, bip []string, dnsArgs ...DNSConfig) map[string]any {
	cfg := map[string]any{
		"Name":           name,
		"GlobalProxy":    "true",
		"RouteOrder":     "block-proxy-direct",
		"DomainStrategy": "IPIfNonMatch",
	}
	putDNS(cfg, DNSOrDefault(dnsArgs))
	putRuleGroups(cfg, direct, proxy, block, dip, pip, bip)
	return cfg
}

// putRuleGroups — единая точка сериализации групп Happ/INCY: пустая группа опускается.
func putRuleGroups(cfg map[string]any, direct, proxy, block, dip, pip, bip []string) {
	groups := []struct {
		key    string
		values []string
	}{
		{"DirectSites", direct}, {"DirectIp", dip},
		{"ProxySites", proxy}, {"ProxyIp", pip},
		{"BlockSites", block}, {"BlockIp", bip},
	}
	for _, group := range groups {
		if len(group.values) > 0 {
			cfg[group.key] = group.values
		}
	}
}

// IncyDeeplink — incy://routing/onadd/<base64url(IncyRoutingJSON)>.
func IncyDeeplink(name string, direct, proxy, block, dip, pip, bip []string, dnsArgs ...DNSConfig) string {
	// GlobalProxy="true" → ProxySites/ProxyIp излишни (всё не-direct и так через прокси).
	// НЕПУСТОЙ ProxySites INCY трактует как split-режим (только эти домены через прокси,
	// остальное напрямую) — потому для GlobalProxy=true ProxySites не включаем.
	cfg := IncyRoutingJSON(name, direct, nil, block, dip, nil, bip, dnsArgs...)
	b, _ := json.Marshal(cfg)
	return "incy://routing/onadd/" + base64.RawURLEncoding.EncodeToString(b)
}

// XrayProxyTag — служебный маркер outbound'а в proxy-правилах XrayRules.
// Тег реального прокси (первый link или клиентский балансер) известен только
// внутри генератора подписки, поэтому правила собираются с маркером, а
// xrayJSONBuild подставляет вместо него фактический тег. В готовый config.json
// маркер не попадает.
const XrayProxyTag = "__xkit_proxy__"

// XrayRules — правила для Xray-JSON подписки (routing.rules). direct/proxy/block.
func XrayRules(direct, proxy, block, dip, pip, bip []string) []map[string]any {
	var rules []map[string]any
	if len(block) > 0 {
		rules = append(rules, map[string]any{"type": "field", "domain": block, "outboundTag": "block"})
	}
	if len(bip) > 0 {
		rules = append(rules, map[string]any{"type": "field", "ip": bip, "outboundTag": "block"})
	}
	if len(direct) > 0 {
		rules = append(rules, map[string]any{"type": "field", "domain": direct, "outboundTag": "direct"})
	}
	if len(dip) > 0 {
		rules = append(rules, map[string]any{"type": "field", "ip": dip, "outboundTag": "direct"})
	}
	// R-13: proxy-списки — явный выбор клиента, раньше они терялись, и
	// серверный RU-direct (regexp:.*\.ru$, geoip:ru) молча перебивал намерение.
	// Правила идут после block/direct, но ДО серверного RU-direct (генератор
	// вставляет extraRules первыми).
	if len(proxy) > 0 {
		rules = append(rules, map[string]any{"type": "field", "domain": proxy, "outboundTag": XrayProxyTag})
	}
	if len(pip) > 0 {
		rules = append(rules, map[string]any{"type": "field", "ip": pip, "outboundTag": XrayProxyTag})
	}
	// остальное через прокси — catch-all в конце ставит генератор
	return rules
}

// ClashRules — правила для Clash/mihomo YAML.
func ClashRules(direct, proxy, block, dip, pip, bip []string) []string {
	var rules []string
	// A-29: defence-in-depth — пропускаем пустые токены (нормализация на API
	// boundary должна убирать их, но генератор не должен плодить malformed
	// `DOMAIN-SUFFIX,,DIRECT` даже при прямом вызове).
	emit := func(s, target string, fn func(string, string) string) {
		if strings.TrimSpace(s) == "" {
			return
		}
		rules = append(rules, fn(s, target))
	}
	for _, s := range block {
		emit(s, "REJECT", ClashRule)
	}
	for _, s := range bip {
		emit(s, "REJECT", ClashIPRule)
	}
	for _, s := range direct {
		emit(s, "DIRECT", ClashRule)
	}
	for _, s := range dip {
		emit(s, "DIRECT", ClashIPRule)
	}
	for _, s := range proxy {
		emit(s, "PROXY", ClashRule)
	}
	for _, s := range pip {
		emit(s, "PROXY", ClashIPRule)
	}
	return rules
}

// ClashRule — общий domain/geosite-токен для Clash и antifilter-подписок.
func ClashRule(s, target string) string {
	if strings.HasPrefix(s, "geosite:") {
		return fmt.Sprintf("GEOSITE,%s,%s", strings.TrimPrefix(s, "geosite:"), target)
	}
	if strings.HasPrefix(s, "domain:") {
		return fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", strings.TrimPrefix(s, "domain:"), target)
	}
	return fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", s, target)
}

// ClashIPRule — общий geoip/CIDR-токен для Clash и antifilter-подписок.
func ClashIPRule(s, target string) string {
	if strings.HasPrefix(s, "geoip:") {
		return fmt.Sprintf("GEOIP,%s,%s,no-resolve", strings.TrimPrefix(s, "geoip:"), target)
	}
	return fmt.Sprintf("IP-CIDR,%s,%s,no-resolve", s, target)
}
