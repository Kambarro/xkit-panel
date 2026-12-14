package subscription

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/kambarro/xkit-panel/internal/routing"
)

// Include only named RU exceptions actually sent as direct routes. A suffix
// like .ru already covers its children; category membership alone is not enough.
func ruExtraSuffixes() []string {
	var out []string
	for _, token := range routing.RUSites() {
		d, ok := strings.CutPrefix(token, "domain:")
		if ok && !strings.HasSuffix(d, ".ru") && !strings.HasSuffix(d, ".su") && !strings.HasSuffix(d, ".xn--p1ai") {
			out = append(out, d)
		}
	}
	return out
}

func writeClashDNS(b *strings.Builder, cfg routing.DNSConfig, extra []string) {
	b.WriteString("dns:\n  enable: true\n  ipv6: false\n  enhanced-mode: fake-ip\n  fake-ip-range: 198.18.0.1/16\n")
	b.WriteString("  fake-ip-filter:\n    - \"*.lan\"\n    - \"*.local\"\n    - \"localhost.ptlogin2.qq.com\"\n    - \"+.msftconnecttest.com\"\n    - \"+.msftncsi.com\"\n")
	writeClashDNSBootstraps(b, cfg)
	b.WriteString("  nameserver:\n")
	for _, address := range cfg.Remote {
		fmt.Fprintf(b, "    - %q\n", address+"#PROXY")
	}
	b.WriteString("  nameserver-policy:\n")
	rules := []string{"geosite:category-ru", "+.ru", "+.su", "+.xn--p1ai"}
	for _, d := range ruExtraSuffixes() {
		for _, line := range extra {
			if line == "DOMAIN-SUFFIX,"+d+",PROXY" {
				break
			}
			if line == "DOMAIN-SUFFIX,"+d+",DIRECT" {
				rules = append(rules, "+."+d)
				break
			}
		}
	}
	for _, rule := range rules {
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

// Only internal resolver traffic matches this rule, not application requests.
func xrayWithDomesticDNS(rules []any) []any {
	return filterXrayRules(append([]any{map[string]any{"type": "field", "inboundTag": []string{domesticDNSTag}, "outboundTag": "direct"}}, rules...))
}

const domesticDNSTag = "xkit-domestic-dns"

func xrayDNSServers(cfg routing.DNSConfig) []any {
	servers := make([]any, 0, len(cfg.Remote)+1)
	for _, address := range cfg.Remote {
		servers = append(servers, address)
	}
	domains := []string{"geosite:category-ru", "regexp:.*\\.ru$", "regexp:.*\\.su$", "regexp:.*\\.xn--p1ai$"}
	for _, d := range ruExtraSuffixes() {
		domains = append(domains, "domain:"+d)
	}
	return append(servers, map[string]any{
		"address": cfg.Domestic,
		"tag":     domesticDNSTag, "skipFallback": true,
		"domains": domains,
	})
}
