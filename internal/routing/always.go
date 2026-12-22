package routing

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
)

// AlwaysRules — правила владельца поверх дефолта: запрет → напрямую → через ноду.
// Пересечения не запрещают сохранение — AlwaysConflicts показывает их в UI.
type AlwaysRules struct {
	BlockTorrent     bool     `json:"block_torrent,omitempty"`
	BlockCategories  []string `json:"block_categories,omitempty"`
	BlockDomains     []string `json:"block_domains,omitempty"`
	BlockIPs         []string `json:"block_ips,omitempty"`
	DirectIPs        []string `json:"direct_ips,omitempty"`
	ProxyIPs         []string `json:"proxy_ips,omitempty"`
	ProxyCategories  []string `json:"proxy_categories"` // geosite:telegram, geoip:cloudflare…
	ProxyDomains     []string `json:"proxy_domains"`    // голые домены (суффикс-матч)
	DirectCategories []string `json:"direct_categories"`
	DirectDomains    []string `json:"direct_domains"`
}

// AlwaysCategory — готовая категория для мультиселекта UI. Наличие проверено разбором
// Loyalsoldier geoip.dat/geosite.dat (install.sh ставит именно их) — 2026-11-26.
type AlwaysCategory struct {
	Token string `json:"token"` // geosite:telegram / geoip:telegram
	Label string `json:"label"`
	Kind  string `json:"kind"` // site | ip
}

var alwaysCategories = []AlwaysCategory{
	{"geosite:telegram", "Telegram", "site"},
	{"geosite:google", "Google", "site"},
	{"geosite:youtube", "YouTube", "site"},
	{"geosite:twitter", "Twitter / X", "site"},
	{"geosite:netflix", "Netflix", "site"},
	{"geosite:category-ai-!cn", "Нейросети (ChatGPT, Claude, Gemini…)", "site"},
	{"geosite:openai", "OpenAI", "site"},
	{"geosite:meta", "Meta (Facebook, Instagram, WhatsApp)", "site"},
	{"geosite:facebook", "Facebook", "site"},
	{"geosite:instagram", "Instagram", "site"},
	{"geosite:whatsapp", "WhatsApp", "site"},
	{"geosite:cloudflare", "Cloudflare", "site"},
	{"geosite:discord", "Discord", "site"},
	{"geosite:spotify", "Spotify", "site"},
	{"geosite:twitch", "Twitch", "site"},
	{"geosite:reddit", "Reddit", "site"},
	{"geosite:tiktok", "TikTok", "site"},
	{"geosite:linkedin", "LinkedIn", "site"},
	{"geosite:github", "GitHub", "site"},
	{"geosite:category-media-ru-blocked", "Заблокированные медиа РФ", "site"},
	{"geosite:category-ru", "РФ-сайты (category-ru)", "site"},
	{"geosite:category-gov-ru", "Госсервисы РФ", "site"},
	{"geosite:microsoft", "Microsoft", "site"},
	{"geosite:apple", "Apple", "site"},
	{"geosite:steam", "Steam", "site"},
	{"geoip:telegram", "Telegram (IP)", "ip"},
	{"geoip:google", "Google (IP)", "ip"},
	{"geoip:netflix", "Netflix (IP)", "ip"},
	{"geoip:cloudflare", "Cloudflare (IP)", "ip"},
	{"geoip:facebook", "Facebook / Meta (IP)", "ip"},
	{"geoip:twitter", "Twitter / X (IP)", "ip"},
	{"geoip:ru", "РФ-адреса (geoip:ru)", "ip"},
	{"geoip:private", "Локальные сети (private)", "ip"},
}

// AlwaysCategories — копия каталога для API/UI.
func AlwaysCategories() []AlwaysCategory {
	out := make([]AlwaysCategory, len(alwaysCategories))
	copy(out, alwaysCategories)
	return out
}

var knownCategory = func() map[string]bool {
	m := make(map[string]bool, len(alwaysCategories))
	for _, c := range alwaysCategories {
		m[c.Token] = true
	}
	return m
}()

// домен: буквы/цифры/дефисы/точки (Unicode до IDNA), без схемы/пути/пробелов/шела.
var domainLabelRe = regexp.MustCompile(`^[\pL\pN]([\pL\pN-]*[\pL\pN])?$`)

// ValidateAlwaysRules — нормализация (lowercase, trim, IDNA, дедуп) + валидация.
// Конфликты direct∩proxy НЕ ошибка — см. AlwaysConflicts.
func ValidateAlwaysRules(ar AlwaysRules) (AlwaysRules, error) {
	var out AlwaysRules
	var err error
	out.BlockTorrent = ar.BlockTorrent
	if out.BlockCategories, err = normCategories(ar.BlockCategories); err != nil {
		return out, fmt.Errorf("block categories: %w", err)
	}
	if out.BlockDomains, err = normDomains(ar.BlockDomains); err != nil {
		return out, fmt.Errorf("block: %w", err)
	}
	if out.BlockIPs, err = normalizeNetworks(ar.BlockIPs); err != nil {
		return out, fmt.Errorf("block: %w", err)
	}
	if out.DirectIPs, err = normalizeNetworks(ar.DirectIPs); err != nil {
		return out, fmt.Errorf("direct: %w", err)
	}
	if out.ProxyIPs, err = normalizeNetworks(ar.ProxyIPs); err != nil {
		return out, fmt.Errorf("proxy: %w", err)
	}
	if out.ProxyCategories, err = normCategories(ar.ProxyCategories); err != nil {
		return out, fmt.Errorf("proxy categories: %w", err)
	}
	if out.DirectCategories, err = normCategories(ar.DirectCategories); err != nil {
		return out, fmt.Errorf("direct categories: %w", err)
	}
	if out.ProxyDomains, err = normDomains(ar.ProxyDomains); err != nil {
		return out, fmt.Errorf("proxy domains: %w", err)
	}
	if out.DirectDomains, err = normDomains(ar.DirectDomains); err != nil {
		return out, fmt.Errorf("direct domains: %w", err)
	}
	return out, nil
}

// Never silently broaden a host address to a subnet or a default route.
func normalizeNetworks(values []string) ([]string, error) {
	seen := make(map[netip.Prefix]bool)
	var out []string
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		p, e := netip.ParsePrefix(v)
		if e != nil {
			ip, err := netip.ParseAddr(v)
			if err != nil || ip.Zone() != "" {
				return nil, fmt.Errorf("неверный IP или CIDR: %q", v)
			}
			p = netip.PrefixFrom(ip, ip.BitLen())
		}
		if p.Bits() == 0 || p.Addr().Is4In6() {
			return nil, fmt.Errorf("недопустимая сеть: %q", v)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("%s: укажите адрес сети %s или отдельный IP без маски", v, p.Masked())
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p.String())
		}
	}
	return out, nil
}

func normCategories(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, c := range in {
		c = strings.ToLower(strings.TrimSpace(c))
		if c == "" || seen[c] {
			continue
		}
		if !knownCategory[c] {
			return nil, fmt.Errorf("неизвестная категория %q (выберите из списка)", c)
		}
		seen[c] = true
		out = append(out, c)
	}
	return out, nil
}

func normDomains(in []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, d := range in {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimSuffix(d, ".")
		if d == "" || seen[d] {
			continue
		}
		if strings.ContainsAny(d, " \t/\\:*?\"'`$;&|()<>@") || net.ParseIP(d) != nil {
			return nil, fmt.Errorf("недопустимый домен %q (только имя без схемы/пути)", d)
		}
		labels := strings.Split(d, ".")
		if len(labels) < 2 {
			return nil, fmt.Errorf("домен %q без зоны (нужен вид example.com)", d)
		}
		for _, l := range labels {
			if !domainLabelRe.MatchString(l) {
				return nil, fmt.Errorf("недопустимая часть домена %q", l)
			}
		}
		// кириллица → punycode: Xray матчит ASCII-форму
		ascii, err := idna.Lookup.ToASCII(d)
		if err != nil {
			return nil, fmt.Errorf("домен %q не приводится к IDNA: %w", d, err)
		}
		if seen[ascii] {
			continue
		}
		seen[ascii] = true
		out = append(out, ascii)
	}
	return out, nil
}

// AlwaysConflictReport — пересечения direct и proxy; Blocks — их пересечения с запретами.
type AlwaysConflictReport struct {
	Blocks     []string `json:"blocks,omitempty"`
	IPs        []string `json:"ips,omitempty"`
	Categories []string `json:"categories"`
	Domains    []string `json:"domains"`
}

func AlwaysConflicts(ar AlwaysRules) AlwaysConflictReport {
	var rep AlwaysConflictReport
	if len(ar.BlockCategories)+len(ar.BlockDomains)+len(ar.BlockIPs) > 0 {
		for _, pair := range []AlwaysRules{
			{DirectCategories: ar.DirectCategories, DirectDomains: ar.DirectDomains, DirectIPs: ar.DirectIPs},
			{DirectCategories: ar.ProxyCategories, DirectDomains: ar.ProxyDomains, DirectIPs: ar.ProxyIPs},
		} {
			pair.ProxyCategories, pair.ProxyDomains, pair.ProxyIPs = ar.BlockCategories, ar.BlockDomains, ar.BlockIPs
			conflicts := AlwaysConflicts(pair)
			rep.Blocks = appendUniq(rep.Blocks, conflicts.Categories)
			rep.Blocks = appendUniq(rep.Blocks, conflicts.Domains)
			rep.Blocks = appendUniq(rep.Blocks, conflicts.IPs)
		}
	}
	for _, v := range ar.ProxyIPs {
		p, e := netip.ParsePrefix(v)
		if e != nil {
			continue
		}
		for _, d := range ar.DirectIPs {
			if q, err := netip.ParsePrefix(d); err == nil && p.Overlaps(q) {
				rep.IPs = append(rep.IPs, v)
				break
			}
		}
	}
	dset := map[string]bool{}
	for _, c := range ar.DirectCategories {
		dset[c] = true
	}
	for _, c := range ar.ProxyCategories {
		if dset[c] {
			rep.Categories = append(rep.Categories, c)
		}
	}
	ddom := map[string]bool{}
	for _, d := range ar.DirectDomains {
		ddom[d] = true
	}
	for _, d := range ar.ProxyDomains {
		// суффикс-пересечение: dup.com vs sub.dup.com в разных списках тоже конфликт
		for dd := range ddom {
			if d == dd || strings.HasSuffix(d, "."+dd) || strings.HasSuffix(dd, "."+d) {
				rep.Domains = append(rep.Domains, d)
				break
			}
		}
	}
	return rep
}

// В группах INCY/Happ категории одного вида идут первым составным токеном.
func splitCategoryTokens(cats []string, kind string) []string {
	var codes []string
	prefix := "geosite:"
	if kind == "ip" {
		prefix = "geoip:"
	}
	for _, c := range cats {
		if strings.HasPrefix(c, prefix) {
			codes = append(codes, strings.TrimPrefix(c, prefix))
		}
	}
	if len(codes) == 0 {
		return nil
	}
	return []string{prefix + strings.Join(codes, ",")}
}

// XrayTokens разворачивает первый составной токен AlwaysRules: Xray 26.11.9
// ищет «telegram,google» как один код в .dat, а не как две категории.
func XrayTokens(domains, ips []string) ([]string, []string) {
	expand := func(tokens []string, prefix string) []string {
		if len(tokens) == 0 || !strings.HasPrefix(tokens[0], prefix) || !strings.Contains(tokens[0], ",") {
			return tokens
		}
		codes := strings.Split(strings.TrimPrefix(tokens[0], prefix), ",")
		for i, code := range codes {
			codes[i] = prefix + code
		}
		return append(codes, tokens[1:]...)
	}
	return expand(domains, "geosite:"), expand(ips, "geoip:")
}

func domainTokens(domains []string) []string {
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		out = append(out, "domain:"+d)
	}
	return out
}

// DomainTokens — экспортированная обёртка domainTokens: голые домены →
// "domain:..." токены для Happ/INCY/Xray deeplink'ов. A-05: antifilter
// blocked-домены передаются в ProxySites deeplink'а как domain-токены, иначе
// при GlobalProxy=false они уходят под catch-all DIRECT.
func DomainTokens(domains []string) []string { return domainTokens(domains) }

// BlockTokens — адресные запреты владельца для мастера и подписок.
func (ar AlwaysRules) BlockTokens() (domains, ips []string) {
	domains = append(splitCategoryTokens(ar.BlockCategories, "site"), domainTokens(ar.BlockDomains)...)
	ips = append(splitCategoryTokens(ar.BlockCategories, "ip"), ar.BlockIPs...)
	return
}

// ProxyTokens — domain/ip списки правила always-proxy.
func (ar AlwaysRules) ProxyTokens() (domains, ips []string) {
	domains = append(splitCategoryTokens(ar.ProxyCategories, "site"), domainTokens(ar.ProxyDomains)...)
	ips = append(splitCategoryTokens(ar.ProxyCategories, "ip"), ar.ProxyIPs...)
	return
}

// DirectTokens — domain/ip списки правила always-direct.
func (ar AlwaysRules) DirectTokens() (domains, ips []string) {
	domains = append(splitCategoryTokens(ar.DirectCategories, "site"), domainTokens(ar.DirectDomains)...)
	ips = append(splitCategoryTokens(ar.DirectCategories, "ip"), ar.DirectIPs...)
	return
}

// AntifilterHappRoutingJSON — Happ routing для antifilter-режима: инверсия дефолта.
// GlobalProxy=false: всё DIRECT, кроме proxy-списка (заблокированное). RouteOrder
// block-direct-proxy: direct-правила матчатся раньше proxy (always-direct выше).
func AntifilterHappRoutingJSON(name string, direct, proxy, block, dip, pip, bip []string, dnsArgs ...DNSConfig) map[string]any {
	cfg := HappRoutingJSON(name, direct, proxy, block, dip, pip, bip, dnsArgs...)
	cfg["GlobalProxy"] = "false"
	cfg["RouteOrder"] = "block-direct-proxy"
	return cfg
}

// AntifilterHappDeeplink — happ://routing/onadd/<base64url(JSON)> в antifilter-инверсии.
func AntifilterHappDeeplink(name string, direct, proxy, block, dip, pip, bip []string, dnsArgs ...DNSConfig) string {
	cfg := AntifilterHappRoutingJSON(name, direct, proxy, block, dip, pip, bip, dnsArgs...)
	b, _ := json.Marshal(cfg)
	return "happ://routing/onadd/" + base64.RawURLEncoding.EncodeToString(b)
}

// AntifilterIncyRoutingJSON is shared by the standalone link and raw subscription.
func AntifilterIncyRoutingJSON(name string, direct, proxy, block, dip, pip, bip []string, dnsArgs ...DNSConfig) map[string]any {
	cfg := IncyRoutingJSON(name, direct, proxy, block, dip, pip, bip, dnsArgs...)
	cfg["GlobalProxy"] = "false"
	cfg["RouteOrder"] = "block-direct-proxy"
	return cfg
}

// AntifilterIncyDeeplink — то же, для INCY (antifilter-инверсия, slim JSON).
func AntifilterIncyDeeplink(name string, direct, proxy, block, dip, pip, bip []string, dnsArgs ...DNSConfig) string {
	b, _ := json.Marshal(AntifilterIncyRoutingJSON(name, direct, proxy, block, dip, pip, bip, dnsArgs...))
	return "incy://routing/onadd/" + base64.RawURLEncoding.EncodeToString(b)
}
