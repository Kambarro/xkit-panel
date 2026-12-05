package routing

import "testing"

func TestDefaultDNS(t *testing.T) {
	cfg := DefaultDNS()
	if cfg.Domestic != "https://dns.adguard-dns.com/dns-query" {
		t.Fatalf("domestic default = %q", cfg.Domestic)
	}
	if len(cfg.Remote) != 2 || cfg.Remote[0] != "https://one.one.one.one/dns-query" || cfg.Remote[1] != "https://dns.google/dns-query" {
		t.Fatalf("remote default = %#v", cfg.Remote)
	}
}

func TestValidateDNS(t *testing.T) {
	custom := DNSConfig{Domestic: " 94.140.14.14 ", Remote: []string{"tls://one.one.one.one", "https://dns.google/dns-query"}}
	got, err := ValidateDNS(custom)
	if err != nil || got.Domestic != "94.140.14.14" {
		t.Fatalf("valid DNS rejected: %#v, %v", got, err)
	}
	if ip := DNSBootstrapIP(DefaultDNS().Domestic); ip != "94.140.14.14" {
		t.Errorf("AdGuard bootstrap = %q", ip)
	}
	for _, bad := range []DNSConfig{
		{Domestic: "ftp://dns.example", Remote: []string{"8.8.8.8"}},
		{Domestic: "https://", Remote: []string{"8.8.8.8"}},
		{Domestic: "https://dns.example/dns-query", Remote: nil},
		{Domestic: "https://dns.example/dns-query", Remote: []string{"not a dns"}},
	} {
		if _, err := ValidateDNS(bad); err == nil {
			t.Errorf("invalid DNS accepted: %#v", bad)
		}
	}
	got, err = ValidateDNS(DNSConfig{})
	if err != nil || got.Domestic != DefaultDNS().Domestic || len(got.Remote) != 2 {
		t.Errorf("empty settings must use defaults: %#v, %v", got, err)
	}
}

func TestDeeplinkDNS(t *testing.T) {
	for name, cfg := range map[string]map[string]any{
		"happ": HappRoutingJSON("XKIT", nil, nil, nil, nil, nil, nil),
		"incy": IncyRoutingJSON("XKIT", nil, nil, nil, nil, nil, nil),
	} {
		if cfg["DomesticDNSDomain"] != DefaultDNS().Domestic || cfg["DomesticDNSIP"] != "94.140.14.14" {
			t.Errorf("%s domestic DNS = %#v", name, cfg)
		}
		if cfg["RemoteDNSDomain"] != DefaultDNS().Remote[0] || cfg["RemoteDNSIP"] != "1.1.1.1" {
			t.Errorf("%s remote DNS = %#v", name, cfg)
		}
	}
	custom := DNSConfig{Domestic: "https://domestic.example/dns-query", Remote: []string{"https://remote.example/dns-query"}}
	cfg := HappRoutingJSON("XKIT", nil, nil, nil, nil, nil, nil, custom)
	if cfg["DomesticDNSDomain"] != custom.Domestic || cfg["RemoteDNSDomain"] != custom.Remote[0] {
		t.Errorf("custom DNS not applied: %#v", cfg)
	}
}
