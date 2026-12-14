package routing

import "testing"

func TestDNSLiteralBootstrapAndInvalidInput(t *testing.T) {
	for address, want := range map[string]string{"https://192.0.2.7/dns-query": "192.0.2.7", "tls://[2001:db8::1]:853": "2001:db8::1"} {
		if got := DNSBootstrapIP(address); got != want {
			t.Errorf("%q got %q", address, got)
		}
	}
	for _, bad := range []string{"https://:443/path", "https://dns.example:65536/query", "https://dns.example/query#bad", "https://user@dns.example/", "tls://dns.example:0"} {
		if _, err := ValidateDNS(DNSConfig{Remote: []string{bad}}); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
