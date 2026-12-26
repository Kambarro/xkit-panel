package bot

import (
	"github.com/kambarro/xkit-panel/internal/store"
	"testing"
)

func TestTelegramNodeBudget(t *testing.T) {
	b, s := newTestBot(t, "")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []store.Node{
		{ID: "down", Host: "first.invalid", SSHPort: 31234, Priority: 1, Enabled: true, Health: "down", TunnelCfg: `{}`, Country: "ZZ"},
		{ID: "backup", Host: "second.invalid", Priority: 2, Enabled: true, Health: "alive", Country: "AA"},
		{ID: "setup", Host: "setup.invalid", Enabled: true, Health: "provisioning"},
		{ID: "off", Host: "off.invalid", Health: "alive"},
	} {
		must(s.UpsertNode(n))
	}
	check := func(want ...string) {
		t.Helper()
		ns, err := b.tr.nodes(t.Context())
		must(err)
		if len(ns) != len(want) {
			t.Fatalf("got %v, want %v", ns, want)
		}
		for i, id := range want {
			if ns[i].ID != id {
				t.Fatalf("order: %v", ns)
			}
		}
	}
	check("down", "backup")
	must(s.SetNodeBilling("backup", 10, 1, 1, 80))
	must(s.AddNodeTraffic("backup", 8<<30))
	check("down")
	must(s.SetNodeBilling("down", 10, 1, 1, 80))
	must(s.AddNodeTraffic("down", 8<<30))
	check()
	must(s.ResetNodeBillingPeriod("down", 1))
	check("down")
	if _, err := s.DB().Exec(`UPDATE nodes SET enabled=0 WHERE id='down'`); err != nil {
		t.Fatal(err)
	}
	must(s.ResetNodeBillingPeriod("down", 2))
	check()
	must(s.ResetNodeBillingPeriod("backup", 3))
	check("backup")
}
