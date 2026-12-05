package subscription

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/kambarro/xkit-panel/internal/routing"
)

func writeClashDNS(b *strings.Builder, cfg routing.DNSConfig) {
	b.WriteString("dns:\n  enable: true\n  ipv6: false\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n")
	b.WriteString("  fake-ip-filter:\n    - \"*.lan\"\n    - \"*.local\"\n    - \"localhost.ptlogin2.qq.com\"\n    - \"+.msftconnecttest.com\"\n    - \"+.msftncsi.com\"\n")
	writeClashDNSBootstraps(b, cfg)
	b.WriteString("  nameserver:\n")
	for _, address := range cfg.Remote {
		fmt.Fprintf(b, "    - %q\n", address+"#PROXY")
	}
	b.WriteString("  nameserver-policy:\n")
	for _, rule := range []string{"geosite:category-ru", "+.ru", "+.su", "+.xn--p1ai"} {
		fmt.Fprintf(b, "    %q:\n      - %q\n", rule, cfg.Domestic+"#DIRECT")
	}
	b.WriteString("  fallback:\n")
	for _, address := range cfg.Remote {
		fmt.Fprintf(b, "    - %q\n", address+"#PROXY")
	}
	b.WriteString("  fallback-filter:\n    geoip: true\n    geoip-code: RU\n    ipcidr:\n      - 240.0.0.0/4\n")
}

func writeClashDNSBootstraps(b *strings.Builder, cfg routing.DNSConfig) {
	var ips []string
	seen := map[string]bool{}
	for _, address := range append([]string{cfg.Domestic}, cfg.Remote...) {
		ip := routing.DNSBootstrapIP(address)
		if ip != "" && !seen[ip] {
			ips = append(ips, ip)
			seen[ip] = true
		}
	}
	if len(ips) > 0 {
		b.WriteString("  default-nameserver:\n")
		for _, ip := range ips {
			fmt.Fprintf(b, "    - %s\n", ip)
		}
	}
	b.WriteString("  proxy-server-nameserver:\n")
	fmt.Fprintf(b, "    - %q\n", cfg.Domestic+"#DIRECT")
	for _, ip := range ips {
		fmt.Fprintf(b, "    - %s\n", ip)
	}
}

func singboxDNSServers(cfg routing.DNSConfig) []any {
	remote := map[string]any{"tag": "remote", "address": cfg.Remote[0], "detour": "select"}
	local := map[string]any{"tag": "local", "address": cfg.Domestic, "detour": "direct"}
	if singboxDNSNeedsResolver(cfg.Remote[0]) {
		remote["address_resolver"] = "bootstrap"
	}
	if singboxDNSNeedsResolver(cfg.Domestic) {
		local["address_resolver"] = "bootstrap"
	}
	bootstrap := routing.DNSBootstrapIP(routing.DefaultDNS().Domestic)
	for _, address := range append([]string{cfg.Domestic}, cfg.Remote...) {
		if ip := routing.DNSBootstrapIP(address); ip != "" {
			bootstrap = ip
			break
		}
	}
	return []any{remote, local, map[string]any{"tag": "bootstrap", "address": bootstrap, "detour": "direct"}}
}

func singboxDNSNeedsResolver(address string) bool {
	u, err := url.Parse(address)
	return err == nil && u.Hostname() != "" && net.ParseIP(u.Hostname()) == nil
}

func xrayDNSServers(cfg routing.DNSConfig) []any {
	servers := make([]any, 0, len(cfg.Remote)+1)
	for _, address := range cfg.Remote {
		servers = append(servers, address)
	}
	return append(servers, map[string]any{
		"address": cfg.Domestic,
		"domains": []string{"geosite:category-ru", "regexp:.*\\.ru$", "regexp:.*\\.su$", "regexp:.*\\.xn--p1ai$"},
	})
}
