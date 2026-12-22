package balancer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

func capacityUsers(t *testing.T, s *store.Store, node string, count int) []string {
	t.Helper()
	var users []string
	for i := range count {
		email := fmt.Sprintf("%s-user-%d", node, i)
		batchClient(t, s, email, "DE", node)
		users = append(users, email)
	}
	return users
}

func checkCapacityEvents(t *testing.T, s *store.Store, want int) {
	t.Helper()
	var n int
	if err := s.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind='node_capacity' AND severity='warn'`).Scan(&n); err != nil || n != want {
		t.Fatalf("capacity events=%d, want %d: %v", n, want, err)
	}
}

func TestSoftCapacityOnlineEpisode(t *testing.T) {
	s, c, _ := batchFixture(t)
	const node = "node-de-1"
	if err := s.SetNodeCapacity(node, 10); err != nil {
		t.Fatal(err)
	}
	// One eligible DE target: idle assignments must stay put between samples.
	if err := s.SetNodeHealth("node-de-2", "down", 3); err != nil {
		t.Fatal(err)
	}
	users := capacityUsers(t, s, node, 12)
	if err := s.SetAssignment(storeAssignment(users[0], "NL", "node-nl-1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`UPDATE nodes SET name='A <B> & C' WHERE id=?`, node); err != nil {
		t.Fatal(err)
	}
	var messages []string
	c.NotifyAdmin = func(_ context.Context, text string) error {
		messages = append(messages, text)
		return nil
	}
	tick := func(count, want int) {
		t.Helper()
		c.xray.Stats = batchStats{read: func() ([]string, error) {
			if count < 0 {
				return nil, errors.New("stats unavailable")
			}
			return append([]string{users[0], "unknown"}, users[:count]...), nil
		}}
		c.reevaluate(t.Context())
		if len(messages) != want {
			t.Fatalf("online=%d: loads=%v notifications=%v, want %d", count, c.loads, messages, want)
		}
		checkCapacityEvents(t, s, want)
	}
	tick(9, 0)
	tick(10, 0)
	tick(-1, 0)
	tick(12, 1)
	for _, part := range []string{"A &lt;B&gt; &amp; C", "12/10", "120%", "онлайн"} {
		if !strings.Contains(messages[0], part) {
			t.Fatalf("missing %q: %s", part, messages[0])
		}
	}
	tick(11, 1)
	tick(-1, 1)
	tick(12, 1)
	tick(10, 1)
	tick(11, 2)
}

func TestSoftCapacityRetry(t *testing.T) {
	s := testStore(t)
	if err := s.SetSetting("bal_default_capacity", "10"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting("bal_notify_cooldown_min", "2"); err != nil {
		t.Fatal(err)
	}
	users := capacityUsers(t, s, "node-de-1", 12)
	synctest.Test(t, func(t *testing.T) {
		var offline bool
		c := NewController(s, &xray.Client{Stats: batchStats{read: func() ([]string, error) {
			if offline {
				return nil, errors.New("stats unavailable")
			}
			return users, nil
		}}})
		attempts := 0
		c.NotifyAdmin = func(_ context.Context, msg string) error {
			attempts++
			if !strings.Contains(msg, "12/10") {
				t.Fatalf("default capacity not used: %s", msg)
			}
			if attempts == 1 {
				return errors.New("bot unavailable")
			}
			return nil
		}
		tick := func(want int) {
			t.Helper()
			c.reevaluate(t.Context())
			if attempts != want {
				t.Fatalf("attempts=%d, want %d", attempts, want)
			}
			checkCapacityEvents(t, s, 1)
		}
		tick(1)
		time.Sleep(2*time.Minute - time.Second)
		tick(1)
		time.Sleep(time.Second)
		offline = true
		tick(1)
		offline = false
		tick(2)
		time.Sleep(3 * time.Minute)
		tick(2)
	})
}

func TestSoftCapacityRulesAvailableDuringDelivery(t *testing.T) {
	s, c, _ := batchFixture(t)
	if err := s.SetNodeCapacity("node-de-1", 1); err != nil {
		t.Fatal(err)
	}
	users := capacityUsers(t, s, "node-de-1", 2)
	c.xray.Stats = batchStats{read: func() ([]string, error) { return users, nil }}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	c.NotifyAdmin = func(context.Context, string) error {
		close(entered)
		<-release
		return nil
	}
	go func() { defer close(done); c.reevaluate(t.Context()) }()
	defer func() { close(release); <-done }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("no notification")
	}
	again := make(chan struct{})
	go func() { defer close(again); c.reevaluate(t.Context()) }()
	select {
	case <-again:
		checkCapacityEvents(t, s, 1)
	case <-time.After(3 * time.Second):
		t.Fatal("notification blocked rule reevaluation")
	}
}

func TestSoftCapacityBothOverLiveRules(t *testing.T) {
	s, c, rpc := batchFixture(t)
	const a, b = "node-de-1", "node-de-2"
	if _, err := s.DB().Exec(`UPDATE nodes SET capacity=10`); err != nil {
		t.Fatal(err)
	}
	users := append(capacityUsers(t, s, a, 12), capacityUsers(t, s, b, 11)...)
	c.xray.Stats = batchStats{read: func() ([]string, error) { return users, nil }}
	push := func(email, country, want string) {
		t.Helper()
		batchClient(t, s, email, country, "")
		got, err := c.PushAssignment(t.Context(), email, country)
		if err != nil || got == nil || got.NodeID != want || got.Country != country {
			t.Fatalf("%s: %v, %v; want %s", email, got, err, want)
		}
		checkNode(t, s, email, country, want)
		if route := baseRoute(t, c.xray, email); route != want {
			t.Fatalf("%s: Xray target %s, want %s", email, route, want)
		}
	}
	push("de", "DE", b)
	push("other", "any", "node-nl-1")
	before := rpc.calls
	c.reevaluate(t.Context())
	c.reevaluate(t.Context())
	if rpc.calls != before || baseRoute(t, c.xray, users[0]) != a || baseRoute(t, c.xray, users[12]) != b {
		t.Fatal("overload changed active rules")
	}
	checkCapacityEvents(t, s, 2) // local warnings even without a bot
	if err := s.SetNodeHealth(b, "down", 3); err != nil {
		t.Fatal(err)
	}
	push("down", "DE", a)
	if _, err := s.DB().Exec(`UPDATE nodes SET health='alive',enabled=0 WHERE id=?`, b); err != nil {
		t.Fatal(err)
	}
	push("disabled", "DE", a)
	if _, err := s.DB().Exec(`UPDATE nodes SET enabled=1 WHERE id=?`, b); err != nil {
		t.Fatal(err)
	}
	if err := s.SetNodeBilling(b, 10, 1, 1, 80); err != nil {
		t.Fatal(err)
	}
	if err := s.AddNodeTraffic(b, 8<<30); err != nil {
		t.Fatal(err)
	}
	push("billing", "DE", a)
}

func TestSoftCapacityUsesFinalMeasurement(t *testing.T) {
	s, c, _ := batchFixture(t)
	if _, err := s.DB().Exec(`UPDATE nodes SET capacity=1`); err != nil {
		t.Fatal(err)
	}
	users := capacityUsers(t, s, "node-de-1", 2)
	batchClient(t, s, "pending", "DE", "") // forces a second online check
	reads := 0
	c.xray.Stats = batchStats{read: func() ([]string, error) {
		reads++
		if reads > 1 {
			return nil, errors.New("lost online sample before commit")
		}
		return users, nil
	}}
	c.reevaluate(t.Context())
	if reads < 2 {
		t.Fatal("no revalidation")
	}
	checkCapacityEvents(t, s, 0)
	if err := s.SetNodeHealth("node-de-1", "down", 3); err != nil {
		t.Fatal(err)
	}
	c.xray.Stats = batchStats{read: func() ([]string, error) { return users, nil }}
	c.reevaluate(t.Context())
	checkCapacityEvents(t, s, 0) // neither the failed source nor a projected overload
	checkNode(t, s, users[0], "DE", "node-de-2")
	c.reevaluate(t.Context())
	checkCapacityEvents(t, s, 1)
}
