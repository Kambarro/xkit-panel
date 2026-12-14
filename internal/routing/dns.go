package routing

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// DNSConfig — единая политика DNS клиентских подписок и deeplink.
type DNSConfig struct {
	Domestic string   `json:"domestic"`
	Remote   []string `json:"remote"`
}

func DefaultDNS() DNSConfig {
	return DNSConfig{
		Domestic: "https://common.dot.dns.yandex.net/dns-query",
		Remote: []string{
			"https://one.one.one.one/dns-query",
			"https://dns.google/dns-query",
		},
	}
}

func ValidateDNS(cfg DNSConfig) (DNSConfig, error) {
	defaults := DefaultDNS()
	empty := strings.TrimSpace(cfg.Domestic) == "" && len(cfg.Remote) == 0
	var err error
	cfg.Domestic = strings.TrimSpace(cfg.Domestic)
	if cfg.Domestic == "" {
		cfg.Domestic = defaults.Domestic
	}
	if cfg.Domestic, err = validDNSAddress(cfg.Domestic); err != nil {
		return DNSConfig{}, fmt.Errorf("domestic DNS: %w", err)
	}
	var remote []string
	for _, address := range cfg.Remote {
		address = strings.TrimSpace(address)
		if address == "" {
			continue
		}
		address, err = validDNSAddress(address)
		if err != nil {
			return DNSConfig{}, fmt.Errorf("remote DNS: %w", err)
		}
		remote = append(remote, address)
	}
	if len(remote) == 0 {
		if !empty {
			return DNSConfig{}, fmt.Errorf("remote DNS: нужен хотя бы один адрес")
		}
		remote = defaults.Remote
	}
	cfg.Remote = remote
	return cfg, nil
}

func validDNSAddress(address string) (string, error) {
	if net.ParseIP(address) != nil {
		return address, nil
	}
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Contains(address, "#") || strings.HasSuffix(u.Host, ":") {
		return "", fmt.Errorf("нужен IP, DoH https:// или DoT tls:// адрес")
	}
	if u.Port() != "" {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return "", fmt.Errorf("недопустимый порт DNS")
		}
	}
	switch u.Scheme {
	case "https", "tls", "dot":
		return address, nil
	default:
		return "", fmt.Errorf("неподдерживаемая схема %q", u.Scheme)
	}
}

func DNSOrDefault(configs []DNSConfig) DNSConfig {
	if len(configs) > 0 {
		if cfg, err := ValidateDNS(configs[0]); err == nil {
			return cfg
		}
	}
	return DefaultDNS()
}

func DNSBootstrapIP(address string) string {
	if net.ParseIP(address) != nil {
		return address
	}
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	host := u.Hostname()
	if net.ParseIP(host) != nil {
		return host
	}
	switch strings.ToLower(host) {
	case "dns.adguard-dns.com":
		return "94.140.14.14"
	case "common.dot.dns.yandex.net", "dns.yandex.ru":
		return "77.88.8.8"
	case "one.one.one.one", "cloudflare-dns.com":
		return "1.1.1.1"
	case "dns.google":
		return "8.8.8.8"
	}
	return ""
}

func putDNS(cfg map[string]any, dns DNSConfig) {
	remote := dns.Remote[0]
	cfg["RemoteDns"] = DNSBootstrapIP(remote)
	cfg["DomesticDns"] = DNSBootstrapIP(dns.Domestic)
	cfg["RemoteDNSType"] = dnsAddressType(remote)
	cfg["RemoteDNSDomain"] = remote
	cfg["RemoteDNSIP"] = DNSBootstrapIP(remote)
	cfg["DomesticDNSType"] = dnsAddressType(dns.Domestic)
	cfg["DomesticDNSDomain"] = dns.Domestic
	cfg["DomesticDNSIP"] = DNSBootstrapIP(dns.Domestic)
}

func dnsAddressType(address string) string {
	if strings.HasPrefix(address, "https://") {
		return "DoH"
	}
	if strings.HasPrefix(address, "tls://") || strings.HasPrefix(address, "dot://") {
		return "DoT"
	}
	return "UDP"
}
