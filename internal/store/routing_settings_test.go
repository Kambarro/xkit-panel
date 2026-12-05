package store

import (
	"context"
	"reflect"
	"testing"

	"github.com/kambarro/xkit-panel/internal/routing"
)

func TestR11StandaloneDNSRollback(t *testing.T) {
	st := openTestStore(t)
	old := routing.DNSConfig{Domestic: "94.140.14.14", Remote: []string{"1.1.1.1"}}
	if err := st.SetDNSSettings(old); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`CREATE TRIGGER r11_dns_reject BEFORE UPDATE ON settings WHEN NEW.key='dns_remote' BEGIN SELECT RAISE(FAIL,'synthetic remote DNS failure'); END`); err != nil {
		t.Fatal(err)
	}
	if err := st.SetDNSSettings(routing.DNSConfig{Domestic: "9.9.9.9", Remote: []string{"8.8.8.8"}}); err == nil {
		t.Fatal("expected injected failure")
	}
	if got := st.DNSSettings(); !reflect.DeepEqual(got, old) {
		t.Fatalf("standalone DNS setter partially applied: %+v", got)
	}
}

func TestR11StorePatchOmittedFieldsAndExplicitDefaults(t *testing.T) {
	st := openTestStore(t)
	mode := "ru-direct"
	on := true
	always := routing.AlwaysRules{ProxyDomains: []string{" New.Example ", "new.example"}}
	dns := routing.DNSConfig{Domestic: " 9.9.9.9 ", Remote: []string{" 8.8.8.8 "}}
	changed, err := st.ApplyRoutingSettings(context.Background(), RoutingSettingsPatch{Mode: &mode, Margin: &on, Always: &always, DNS: &dns})
	if err != nil || !changed {
		t.Fatalf("initial apply changed=%v err=%v", changed, err)
	}
	if got := st.AlwaysRules(); len(got.ProxyDomains) != 1 || got.ProxyDomains[0] != "new.example" {
		t.Fatal("always rules were not normalized")
	}
	auto := ""
	if _, err := st.ApplyRoutingSettings(context.Background(), RoutingSettingsPatch{Mode: &auto}); err != nil {
		t.Fatal(err)
	}
	if st.RoutingMode() != "" || !st.AntifilterMargin() || st.DNSSettings().Domestic != "9.9.9.9" {
		t.Fatal("omitted fields changed or explicit auto mode lost")
	}
	off := false
	changed, err = st.ApplyRoutingSettings(context.Background(), RoutingSettingsPatch{Margin: &off})
	if err != nil || !changed || st.AntifilterMargin() {
		t.Fatal("explicit off not applied")
	}
	changed, err = st.ApplyRoutingSettings(context.Background(), RoutingSettingsPatch{Margin: &off})
	if err != nil || changed {
		t.Fatal("unchanged margin should not request refresh")
	}
	if always.ProxyDomains[0] != " New.Example " || dns.Domestic != " 9.9.9.9 " {
		t.Fatal("normalization mutated caller's request")
	}
}

func TestR11StoreRejectsBeforeWrites(t *testing.T) {
	for _, which := range []string{"mode", "dns", "always", "cancelled-context"} {
		t.Run(which, func(t *testing.T) {
			st := openTestStore(t)
			if err := st.SetRoutingMode("solo"); err != nil {
				t.Fatal(err)
			}
			mode := "ru-direct"
			on := true
			p := RoutingSettingsPatch{Mode: &mode, Margin: &on}
			ctx := context.Background()
			switch which {
			case "mode":
				mode = "invalid"
			case "dns":
				p.DNS = &routing.DNSConfig{Domestic: "invalid", Remote: []string{"1.1.1.1"}}
			case "always":
				p.Always = &routing.AlwaysRules{ProxyDomains: []string{"bad domain"}}
			case "cancelled-context":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, err := st.ApplyRoutingSettings(ctx, p); err == nil {
				t.Fatal("invalid/cancelled update accepted")
			}
			if st.RoutingMode() != "solo" || st.AntifilterMargin() {
				t.Fatal("rejected update mutated settings")
			}
		})
	}
}
