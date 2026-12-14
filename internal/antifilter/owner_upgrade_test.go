package antifilter

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// v1.9.4 serialized only the four owner lists. Reading an old policy must
// not implicitly rewrite it, including during an automatic list refresh.
func TestOwnerUpgradeRefreshRestart(t *testing.T) {
	e := newTestEnv(t)
	path := filepath.Join(t.TempDir(), "owner.db")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	open := func() *store.Store {
		s, err := store.Open(path)
		must(err)
		t.Cleanup(func() { s.Close() })
		must(s.SeedRoutingModeDefault())
		return s
	}
	st := open()
	must(st.SetRoutingMode("antifilter"))
	must(st.UpsertNode(store.Node{ID: "nr", Host: "127.0.0.1", Country: "NL", Enabled: true, Health: "alive"}))
	const email = "owner-check@test.invalid"
	must(st.UpsertClient(store.Client{Email: email, UUID: "fixture", SubID: "fixture", Enabled: true}))
	must(st.SetAdsBlock(email, 2))
	const legacy = `{"proxy_categories":["geosite:telegram"],"proxy_domains":["route.example"],"direct_categories":null,"direct_domains":["local.example"]}`
	must(st.SetSetting("always_rules", legacy))
	must(st.Close())
	st = open()
	owner, err := st.AlwaysRulesChecked()
	must(err)
	if !reflect.DeepEqual(owner.ProxyCategories, []string{"geosite:telegram"}) || !reflect.DeepEqual(owner.ProxyDomains, []string{"route.example"}) || !reflect.DeepEqual(owner.DirectDomains, []string{"local.example"}) || owner.BlockTorrent || len(owner.BlockDomains)+len(owner.BlockIPs) != 0 {
		t.Fatal(owner)
	}
	raw := legacy
	check := func() {
		t.Helper()
		p, err := st.ReadSubscriptionPolicy(t.Context(), email)
		must(err)
		if st.GetSetting("always_rules", "") != raw || p.Mode != "antifilter" || p.Ads != 2 || !reflect.DeepEqual(p.Always, owner) {
			t.Fatalf("policy drift: %+v", p)
		}
	}
	m := NewManager(st, e.cache, e.asset)
	now := time.Unix(1800000000, 0)
	m.Now = func() time.Time { return now }
	var ack routingAck
	calls := 0
	refresh := func(want int) {
		t.Helper()
		m.backgroundRefresh(t.Context(), &ack, func(context.Context) error { check(); calls++; return nil })
		check()
		if calls != want || !m.Ready() {
			t.Fatalf("apply=%d want %d, state=%+v", calls, want, st.AntifilterState())
		}
	}
	check()
	refresh(1)
	refresh(1)
	owner.BlockTorrent = true
	owner.BlockDomains = []string{"deny.example"}
	owner.BlockIPs = []string{"192.0.2.0/24", "2001:db8::/32"}
	must(st.SetAlwaysRules(owner))
	raw = st.GetSetting("always_rules", "")
	check()
	e.srcs["subnet"].body = genLines(69, "192.0.2")
	e.srcs["subnet"].etag = `"sn2"`
	refresh(2)
	e.srcs["community"].status.Store(500)
	refresh(2)
	if st.AntifilterState().Error == "" {
		t.Fatal("source error missed")
	}
	now = now.Add(25 * time.Hour)
	refresh(3)
	if st.AntifilterState().Source != "fallback" {
		t.Fatal("fallback not exercised")
	}
	must(st.Close())
	st = open()
	check()
	e.srcs["community"].status.Store(0)
	m = NewManager(st, e.cache, e.asset)
	m.Now = func() time.Time { return now }
	ack = routingAck{}
	refresh(4)
	if st.AntifilterState().Source != "live" {
		t.Fatal("live source not restored")
	}
}
