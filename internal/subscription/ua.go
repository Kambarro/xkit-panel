package subscription

import "strings"

// UA-фильтрация (идея из обзора mikan): каждому приложению отдаём только те
// протоколы, которые оно реально умеет. Неизвестный клиент получает всё —
// лучше лишнее, чем пустая подписка.
//
// Схемы, которые мы генерируем: vless, vmess, trojan, ss, hysteria2, tuic,
// naive+https, mieru. Намеренно консервативно: если не уверены в поддержке —
// протокол не режем (кроме случаев, где клиент точно не умеет).

var (
	// v2rayNG/v2rayN/NekoBox — Xray-семейство: QUIC-протоколов нет.
	schemesV2Ray = map[string]bool{
		"vless": true, "vmess": true, "trojan": true, "ss": true, "socks": true, "http": true,
	}
	// Happ (Xray-ядро + hysteria2/tuic).
	schemesHapp = map[string]bool{
		"vless": true, "vmess": true, "trojan": true, "ss": true,
		"hysteria2": true, "tuic": true,
	}
	// Hiddify — sing-box ядро, широкий набор.
	schemesHiddify = map[string]bool{
		"vless": true, "vmess": true, "trojan": true, "ss": true,
		"hysteria2": true, "tuic": true, "naive+https": true, "mieru": true,
	}
	// Shadowrocket — очень широкий набор (включая anytls).
	schemesShadowrocket = map[string]bool{
		"vless": true, "vmess": true, "trojan": true, "ss": true, "ssr": true,
		"hysteria2": true, "tuic": true, "anytls": true,
	}
	// Clash/mihomo/Stash.
	schemesClash = map[string]bool{
		"vless": true, "vmess": true, "trojan": true, "ss": true,
		"hysteria2": true, "tuic": true,
	}
	// sing-box (SFA/SFI/SFM).
	schemesSingbox = map[string]bool{
		"vless": true, "vmess": true, "trojan": true, "ss": true,
		"hysteria2": true, "tuic": true, "anytls": true, "mieru": true,
	}
)

// ClientSchemes — какие схемы поддерживает клиент по User-Agent.
// Второе значение false = клиент не опознан, фильтровать нельзя.
func ClientSchemes(ua string) (map[string]bool, bool) {
	u := strings.ToLower(ua)
	switch {
	case u == "":
		return nil, false
	case strings.Contains(u, "shadowrocket"):
		return schemesShadowrocket, true
	case strings.Contains(u, "hiddify"):
		return schemesHiddify, true
	case strings.Contains(u, "happ"):
		return schemesHapp, true
	case strings.Contains(u, "streisand"):
		return schemesShadowrocket, true // набор как у Shadowrocket
	case strings.Contains(u, "sing-box"), strings.Contains(u, "sfa/"), strings.Contains(u, "sfi/"), strings.Contains(u, "sfm/"):
		return schemesSingbox, true
	case strings.Contains(u, "clash"), strings.Contains(u, "mihomo"), strings.Contains(u, "stash"):
		return schemesClash, true
	case strings.Contains(u, "v2rayng"), strings.Contains(u, "v2rayn"),
		strings.Contains(u, "nekobox"), strings.Contains(u, "nekoray"):
		return schemesV2Ray, true
	}
	return nil, false
}

// FilterLinksByUA оставляет ссылки с поддерживаемыми схемами.
// Неизвестный клиент или пустой UA → возвращает всё как есть.
func FilterLinksByUA(ua string, links []string) []string {
	schemes, known := ClientSchemes(ua)
	if !known {
		return links
	}
	out := make([]string, 0, len(links))
	for _, link := range links {
		if schemes[linkScheme(link)] {
			out = append(out, link)
		}
	}
	return out
}

// linkScheme — схема ссылки: "vless://…" → "vless", "naive+https://…" → "naive+https".
func linkScheme(link string) string {
	i := strings.Index(link, "://")
	if i <= 0 {
		return ""
	}
	return strings.ToLower(link[:i])
}