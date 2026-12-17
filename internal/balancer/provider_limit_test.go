package balancer

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/store"
	"testing"
)

func TestProviderNotifications(t *testing.T) {
	s := testStore(t)
	const id = "node-de-1"
	count := 0
	c := Controller{store: s, NotifyAdmin: func(context.Context, string) error { count++; return nil }}
	if err := s.SetNodeBilling(id, 10, 1, 1); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		gib  int64
		want int
	}{{7, 0}, {1, 1}, {0, 1}, {2, 2}, {0, 2}} {
		if err := s.AddNodeTraffic(id, step.gib<<30); err != nil {
			t.Fatal(err)
		}
		c.billingAlerts(context.Background(), id, "DE")
		if count != step.want {
			t.Fatalf("got %d want %d", count, step.want)
		}
	}
}

func TestProviderLimit(t *testing.T) {
	s := testStore(t)
	b := New(s, nil)
	const id = "node-de-1"
	check := func(want string) {
		t.Helper()
		n, err := b.PickNode("DE", nil)
		if err != nil || n == nil || n.ID != want {
			t.Fatalf("want %s, got %v %v", want, n, err)
		}
	}
	if err := s.SetNodeBilling(id, 10, 1, 1, 80); err != nil {
		t.Fatal(err)
	}
	if err := s.AddNodeTraffic(id, (8<<30)-1); err != nil {
		t.Fatal(err)
	}
	check(id)
	if err := s.AddNodeTraffic(id, 1); err != nil {
		t.Fatal(err)
	}
	check("node-de-2")
	const email = "quota@example.test"
	if err := s.UpsertClient(store.Client{Email: email, UUID: "quota", SubID: "quota", Country: "DE", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAssignment(store.Assignment{Email: email, Country: "DE", NodeID: id, Status: "active", RuleTag: "c:quota"}); err != nil {
		t.Fatal(err)
	}
	in, err := loadRoutingInputs(s)
	if err != nil {
		t.Fatal(err)
	}
	changes := newPlacement(in, map[string]bool{email: true}, nil).plan(nil, nil, nil)
	if len(changes) != 1 || changes[0].NodeID != "node-de-2" {
		t.Fatal(changes)
	}
	if err := s.SetAssignmentBatch(context.Background(), in.guardedWrites(changes)); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetNodeBillingPeriod(id, 123); err != nil {
		t.Fatal(err)
	}
	check(id)
}
