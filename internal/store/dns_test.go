package store

import (
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/routing"
)

func TestDNSSettings(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got := st.DNSSettings(); got.Domestic != routing.DefaultDNS().Domestic || len(got.Remote) != 2 {
		t.Fatalf("defaults = %#v", got)
	}
	custom := routing.DNSConfig{Domestic: "94.140.14.14", Remote: []string{"1.1.1.1", "https://dns.google/dns-query"}}
	if err := st.SetDNSSettings(custom); err != nil {
		t.Fatal(err)
	}
	got := st.DNSSettings()
	if got.Domestic != custom.Domestic || len(got.Remote) != 2 || got.Remote[1] != custom.Remote[1] {
		t.Fatalf("persisted DNS = %#v", got)
	}
	if st.GetSetting("dns_domestic", "") != custom.Domestic || st.GetSetting("dns_remote", "") == "" {
		t.Fatal("DNS settings keys not persisted")
	}
}
