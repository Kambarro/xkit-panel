package store

import (
	"context"
	"errors"
	"testing"

	"github.com/kambarro/xkit-panel/internal/routing"
)

func TestSubscriptionPolicyRead(t *testing.T) {
	st := openTestStore(t)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	const email = "family@example.invalid"
	must(st.UpsertClient(Client{Email: email, Enabled: true, UUID: "test", SubID: "qa"}))
	read := func() SubscriptionPolicy {
		t.Helper()
		p, e := st.ReadSubscriptionPolicy(t.Context(), email)
		must(e)
		return p
	}
	if p := read(); p.Mode != "solo" || p.DNS.Domestic != routing.DefaultDNS().Domestic || len(p.Base.DirectSites) == 0 {
		t.Fatal(p)
	}
	must(st.UpsertNode(Node{ID: "test", Name: "test", Host: "127.0.0.1", Enabled: true}))
	must(st.SetAdsBlock(email, 2))
	must(st.SetAlwaysRules(routing.AlwaysRules{DirectDomains: []string{"test.example"}}))
	must(st.SetDNSSettings(routing.DNSConfig{Domestic: "192.0.2.1", Remote: []string{"192.0.2.2"}}))
	if p := read(); p.Mode != "ru-direct" || p.DNS.Domestic != "192.0.2.1" || p.DNS.Remote[0] != "192.0.2.2" || p.Ads != 2 || len(p.Always.DirectDomains) != 1 {
		t.Fatal(p)
	}
	for key, bad := range map[string]string{"always_rules": "{", "default_routing": "null", "dns_remote": "broken", "dns_domestic": "invalid", "routing_mode": "unknown"} {
		old := st.GetSetting(key, "")
		must(st.SetSetting(key, bad))
		if _, e := st.ReadSubscriptionPolicy(t.Context(), email); e == nil {
			t.Errorf("ignored broken %s", key)
		}
		must(st.SetSetting(key, old))
		read()
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e := st.ReadSubscriptionPolicy(ctx, email); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
	if _, e := st.ReadSubscriptionPolicy(t.Context(), "unknown"); e == nil {
		t.Fatal("missing client accepted")
	}
}
