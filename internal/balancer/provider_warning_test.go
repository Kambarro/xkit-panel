package balancer

import (
	"context"
	"testing"
)

func TestProviderWarningThreshold(t *testing.T) {
	s := testStore(t)
	var calls []string
	c := Controller{store: s, NotifyAdmin: func(_ context.Context, msg string) error { calls = append(calls, msg); return nil }}
	if err := s.SetSetting("bal_node_alert_pct", "90"); err != nil {
		t.Fatal(err)
	}
	const a, b = "node-de-1", "node-de-2"
	for _, id := range []string{a, b} {
		if err := s.SetNodeBilling(id, 100, 1, 1, 98); err != nil {
			t.Fatal(err)
		}
		if err := s.AddNodeTraffic(id, (85<<30)-1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.SetNodeWarning(t.Context(), b, 85); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		for range 2 {
			for _, id := range []string{a, b} {
				c.billingAlerts(t.Context(), id, id)
			}
		}
		if len(calls) != want {
			t.Fatalf("got %v want %d notices", calls, want)
		}
	}
	check(0)
	if err := s.AddNodeTraffic(b, 1); err != nil {
		t.Fatal(err)
	}
	check(1)
	if err := s.SetSetting("bal_node_alert_pct", "84"); err != nil {
		t.Fatal(err)
	}
	check(2)
	if s.GetNodeBilling(a).Limited() || s.GetNodeBilling(b).Limited() {
		t.Fatal("warning stopped assignments")
	}
	if err := s.AddNodeTraffic(a, 16<<30); err != nil {
		t.Fatal(err)
	}
	check(3)
	if err := s.ResetNodeBillingPeriod(b, 123); err != nil {
		t.Fatal(err)
	}
	if err := s.AddNodeTraffic(b, 85<<30); err != nil {
		t.Fatal(err)
	}
	check(4)
}
