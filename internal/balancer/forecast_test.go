package balancer

import (
	"github.com/kambarro/xkit-panel/internal/store"
	"testing"
)

func TestForecastSnapshot(t *testing.T) {
	st := testStore(t)
	ns, err := st.AllNodesFull()
	if err != nil {
		t.Fatal(err)
	}
	bs := st.BalancerSettings()
	if len(ForecastSnapshot(ns, nil, bs)) != 0 {
		t.Fatal("unknown load was treated as zero")
	}
	for i := range ns {
		if ns[i].ID == "node-de-1" {
			ns[i].Billing = store.NodeBilling{LimitGB: 1, Threshold: 100, UsedBytes: 1 << 30}
		}
	}
	got := ForecastSnapshot(ns, SnapshotLoads(ns, nil, map[string]bool{}, bs.DefaultCapacity), bs)
	if got["DE"] != "Frankfurt-2" || got["any"] == "" {
		t.Fatal(got)
	}
}
