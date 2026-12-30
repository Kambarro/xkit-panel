package systemapi

import (
	"context"
	"testing"
)

func TestResolverTransports(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r, err := CheckXrayResolvers(ctx, []byte(`{"dns":{"servers":["https://dns.google/dns-query","tls://one.one.one.one","tcp://192.0.2.1"]}}`))
	if err != nil || r.Omitted != 0 || len(r.Checks) != 6 {
		t.Fatalf("transports missing: %+v %v", r, err)
	}
	for i, c := range r.Checks {
		if c.Network != []string{"doh", "dot", "tcp"}[i/2] || c.Status != "incomplete" {
			t.Error(c)
		}
	}
	for _, u := range []string{"https://dns.google@other.invalid/dns-query", "https://dns.google/private", "https://dns.google:444/dns-query", "https://dns.google/dns-query?token=hidden", "tls://one.one.one.one#extra", "tls://192.0.2.53:123", "https://unknown.example/dns-query"} {
		r, err := CheckXrayResolvers(ctx, []byte(`{"dns":{"servers":["`+u+`"]}}`))
		if err != nil || r.Omitted != 1 || len(r.Checks) != 0 {
			t.Error("unexpected probe:", u)
		}
	}
}
