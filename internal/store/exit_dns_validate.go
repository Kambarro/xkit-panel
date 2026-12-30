package store

import (
	"errors"
	"net/netip"
	"net/url"
)

var specialDNSPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

// A resolver name would need a separate bootstrap policy. Fixed URL forms also
// exclude credentials, query strings, arbitrary ports and local route bypasses.
func exitDNSEndpoint(raw string) string {
	if len(raw) > 96 {
		return ""
	}
	ip, err := netip.ParseAddr(raw)
	if err == nil && ip.String() != raw {
		return "" // The preview and the Xray worker must agree on exact address spelling.
	}
	kind := "udp"
	if err != nil {
		u, e := url.Parse(raw)
		if e != nil {
			return ""
		}
		ip, err = netip.ParseAddr(u.Hostname())
		host := ip.String()
		if ip.Is6() {
			host = "[" + host + "]"
		}
		switch raw {
		case "tcp://" + host, "tcp://" + host + ":53":
			kind = "tcp"
		case "https://" + host + "/dns-query", "https://" + host + ":443/dns-query":
			kind = "https"
		default:
			return ""
		}
	}
	if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip)) {
		return ""
	}
	for _, prefix := range specialDNSPrefixes {
		if prefix.Contains(ip) {
			return ""
		}
	}
	return kind + ":" + ip.String()
}

// ValidateExitDNS validates a template, not reachability or AWG compatibility.
func ValidateExitDNS(servers []string) error {
	if len(servers) > 3 {
		return errors.New("допустимо до трёх DNS-серверов")
	}
	seen := make(map[string]bool)
	for _, raw := range servers {
		key := exitDNSEndpoint(raw)
		if key == "" || seen[key] {
			return errors.New("недопустимый или повторный DNS-сервер")
		}
		seen[key] = true
	}
	return nil
}
