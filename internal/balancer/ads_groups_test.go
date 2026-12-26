package balancer

import (
	"encoding/json"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/store"
	routercmd "github.com/xtls/xray-core/app/router/command"
	xnet "github.com/xtls/xray-core/common/net"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func adsFixture(n int) ([]store.Client, map[string]int) {
	clients := make([]store.Client, n)
	levels := map[string]int{}
	for i := range clients {
		email := fmt.Sprintf("group-%03d@test", i)
		clients[i] = store.Client{Email: email, Enabled: true}
		levels[email] = 1 + i%2
	}
	return clients, levels
}
func TestAdsCacheReplacement(t *testing.T) {
	dir := writeTestGeoFiles(t)
	a, err := compiledAds(2)
	if err != nil {
		t.Fatal(err)
	}
	b, err := compiledAds(2)
	if err != nil || a.domains[0] != b.domains[0] {
		t.Fatal("cache miss", err)
	}
	// Only the synthetic asset under t.TempDir is changed.
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := compiledAds(2); err == nil {
		t.Fatal("stale categories after replacement")
	}
}

func TestAdsGroupMembership(t *testing.T) {
	clients, levels := adsFixture(100)
	clients = append(clients, store.Client{Email: "disabled", Enabled: false}, store.Client{Email: "off", Enabled: true})
	levels["disabled"] = 1
	rules, raw, err := adsBlockUserRules(clients, levels)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 || len(raw) != 2 {
		t.Fatalf("100 filtered clients: got %d rules, want 2", len(rules))
	}
	for i, r := range rules {
		if len(r.UserEmail) != 50 || !slices.Equal(r.UserEmail, raw[i].(map[string]any)["user"].([]string)) {
			t.Fatal("wrong scope")
		}
		for _, email := range r.UserEmail {
			if levels[email] != i+1 || email == "disabled" {
				t.Fatal(email)
			}
		}
	}
	before, _ := json.Marshal(raw)
	slices.Reverse(clients)
	_, again, err := adsBlockUserRules(clients, levels)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(again)
	if string(before) != string(after) {
		t.Fatal("input order changed groups")
	}
}
func BenchmarkAdsGroupSwitch100(b *testing.B)  { benchmarkAdsSwitch(b, 100) }
func BenchmarkAdsGroupSwitch1000(b *testing.B) { benchmarkAdsSwitch(b, 1000) }
func benchmarkAdsSwitch(b *testing.B, n int) {
	clients, levels := adsFixture(n)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		levels[clients[0].Email] = 1 + i%2
		_, rules, err := adsBlockUserRules(clients, levels)
		if err != nil {
			b.Fatal(err)
		}
		data, err := json.Marshal(rules)
		if err != nil {
			b.Fatal(err)
		}
		if i == 0 {
			b.ReportMetric(float64(len(data)), "json-B")
			b.ReportMetric(float64(len(rules)), "rules")
		}
	}
}

// AdsReceiptFixture exposes the real publication path to the HTTP test without an import cycle.
func AdsReceiptFixture(t *testing.T, afterApply func()) (*store.Store, *Controller, *int) {
	t.Helper()
	st, ctrl, rpc := batchFixture(t)
	rpc.afterApply = afterApply
	return st, ctrl, &rpc.calls
}

func TestAdsGroupLive(t *testing.T) {
	writeTestGeoFiles(t)
	st := testStore(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.SetRoutingMode("solo"))
	levels := []int{1, 1, 2, 2, 0, 2}
	names := []string{"a@test", "b@test", "c@test", "d@test", "off@test", "disabled@test"}
	for i, email := range names {
		cl := testClient(email, "NL", 2)
		cl.Enabled = i != 5
		cl.UUID = fmt.Sprintf("uuid-%d", i)
		cl.SubID = fmt.Sprintf("sub-%d", i)
		must(st.UpsertClient(cl))
		must(st.SetAdsBlock(email, levels[i]))
	}
	const base = `{"rules":[{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}`
	xc := startXrayAPI(t, base)
	old := masterConfigPath
	masterConfigPath = filepath.Join(t.TempDir(), "config.json")
	t.Cleanup(func() { masterConfigPath = old })
	must(os.WriteFile(masterConfigPath, []byte(`{"routing":`+base+`}`), 0600))
	c := NewController(st, xc)
	check := func() {
		t.Helper()
		must(c.SyncRulesChecked(t.Context()))
		if c.RulesMissing(t.Context()) {
			t.Fatal("false drift")
		}
		for i, email := range names {
			for domain, min := range map[string]int{"ads.example.invalid": 1, "mc.yandex.ru": 2, "plain.example": 3} {
				want := "direct"
				if i != 5 && levels[i] >= min {
					want = "blackhole"
				}
				r, e := xc.TestRoutingContext(t.Context(), &routercmd.RoutingContext{InboundTag: "vless-reality", User: email, TargetDomain: domain, TargetPort: 443, Network: xnet.Network_TCP})
				if e != nil || r.GetOutboundTag() != want {
					t.Fatalf("%s %s: got %s want %s %v", email, domain, r.GetOutboundTag(), want, e)
				}
			}
		}
	}
	check()
	// Same sizes but different members must also be detected.
	levels[1], levels[2] = levels[2], levels[1]
	must(st.SetAdsBlock(names[1], levels[1]))
	must(st.SetAdsBlock(names[2], levels[2]))
	if !c.RulesMissing(t.Context()) {
		t.Fatal("swap went unnoticed")
	}
	check()
	levels[0] = 2
	must(st.SetAdsBlock(names[0], 2))
	if !c.RulesMissing(t.Context()) {
		t.Fatal("membership drift missed")
	}
	check()
	// A failed read must preserve disk and active filters.
	prev, err := os.ReadFile(masterConfigPath)
	must(err)
	_, err = st.DB().Exec(`ALTER TABLE clients RENAME COLUMN ads_block TO unavailable_ads`)
	must(err)
	if c.SyncRulesChecked(t.Context()) == nil {
		t.Fatal("bad settings accepted")
	}
	current, err := os.ReadFile(masterConfigPath)
	must(err)
	if !slices.Equal(prev, current) {
		t.Fatal("disk changed on error")
	}
	got, err := xc.TestRoutingContext(t.Context(), &routercmd.RoutingContext{InboundTag: "vless-reality", User: names[0], TargetDomain: "mc.yandex.ru", TargetPort: 443, Network: xnet.Network_TCP})
	must(err)
	if got.GetOutboundTag() != "blackhole" {
		t.Fatal("filter lost after SQL failure")
	}
	_, err = st.DB().Exec(`ALTER TABLE clients RENAME COLUMN unavailable_ads TO ads_block`)
	must(err)
	for i := range names {
		levels[i] = 0
		must(st.SetAdsBlock(names[i], 0))
	}
	if !c.RulesMissing(t.Context()) {
		t.Fatal("last filter removal missed")
	}
	check()
}
