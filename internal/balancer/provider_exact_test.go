package balancer

import (
	"context"
	"testing"
)

func TestProviderExactWarning(t *testing.T) {
	s := testStore(t)
	const id = "node-de-1"
	if err := s.SetNodeBilling(id, 100, 1, 1, 97); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetNodeWarning(t.Context(), id, 29); err != nil {
		t.Fatal(err)
	}
	count := 0
	c := Controller{store: s, NotifyAdmin: func(context.Context, string) error { count++; return nil }}
	for i, d := range []int64{(29 << 30) - 1, 1, 1} {
		if err := s.AddNodeTraffic(id, d); err != nil {
			t.Fatal(err)
		}
		c.billingAlerts(t.Context(), id, id)
		if count != min(i, 1) {
			t.Fatalf("at step %d got %d alerts", i, count)
		}
	}
}
