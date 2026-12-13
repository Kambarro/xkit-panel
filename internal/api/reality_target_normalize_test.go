package api

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
)

func TestNormalizeRealityTargetProducesValidXrayDestination(t *testing.T) {
	for _, tc := range []struct{ input, dest, sni string }{
		{"example.com", "example.com:443", "example.com"},
		{" EXAMPLE.com. ", "example.com:443", "example.com"},
		{"example.com:8443", "example.com:8443", "example.com"},
		{"192.0.2.10", "192.0.2.10:443", "192.0.2.10"},
		{"2001:db8::1", "[2001:db8::1]:443", "2001:db8::1"},
		{"[2001:db8::1]", "[2001:db8::1]:443", "2001:db8::1"},
		{"[2001:db8::1]:8443", "[2001:db8::1]:8443", "2001:db8::1"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			dest, sni, err := normalizeRealityTarget(tc.input)
			if err != nil || dest != tc.dest || sni != tc.sni {
				t.Fatalf("got (%q,%q,%v), want (%q,%q,nil)", dest, sni, err, tc.dest, tc.sni)
			}
			raw, err := json.Marshal(dest)
			if err != nil {
				t.Fatal(err)
			}
			cfg := conf.REALITYConfig{Dest: raw, ServerNames: []string{sni}, PrivateKey: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), ShortIds: []string{"abcd"}}
			if _, err := cfg.Build(); err != nil {
				t.Fatalf("normalized target is rejected by the real Xray parser: %v", err)
			}
		})
	}
}

func TestNormalizeRealityTargetRejectsMalformedInputs(t *testing.T) {
	for _, input := range []string{"", "https://example.com", "example.com/path", "a b.example", "*.example.com", "bad_name.example", "user@example.com", "example.com?x=1", "host:", ":443", "host:0", "host:65536", "host:-1", "host:+443", "[not-ipv6]", "-bad.example", "bad..example", "example.com\nunsafe"} {
		t.Run(input, func(t *testing.T) {
			if dest, sni, err := normalizeRealityTarget(input); err == nil {
				t.Fatalf("accepted malformed target %q as dest=%q sni=%q", input, dest, sni)
			}
		})
	}
}
