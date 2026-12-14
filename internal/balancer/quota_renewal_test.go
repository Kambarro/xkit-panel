package balancer

import (
	"testing"
	"time"
)

func TestPeriodQuotaMissingDirection(t *testing.T) {
	for _, tc := range []struct {
		name, direction string
		fallback        bool
	}{
		{"bulk-down", "downlink", false}, {"bulk-up", "uplink", false},
		{"fallback-down", "downlink", true}, {"fallback-up", "uplink", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, rpc := accountingFixture(t, 1)
			const email = "c0@test"
			key := "user>>>c0@test>>>traffic>>>" + tc.direction
			original := rpc.counters[key]
			c.collectTraffic(t.Context())
			delete(rpc.counters, key)
			if tc.fallback {
				rpc.failures["user>>>"] = true
			}
			before := rpc.calls
			if err := c.store.RenewClientQuota(email, 0, 100, func(e string) (int64, int64, bool) {
				return c.xray.QuotaBaseline(t.Context(), e)
			}); err != nil {
				t.Fatal(err)
			}
			if rpc.calls-before != 2 {
				t.Errorf("incomplete baseline: got %d attempts, want 2", rpc.calls-before)
			}
			c.collectTraffic(t.Context())
			check := func(want int64) {
				t.Helper()
				c.collectTraffic(t.Context())
				cl, err := c.store.GetClient(email)
				tot := c.store.GetTrafficTotal("client", email)
				h := c.store.AllTrafficPeriods("client")[email]
				if err != nil || cl == nil || cl.UsedBytes != want || tot == nil || tot.UpBytes+tot.DownBytes != 30+want || h.Today != 30+want {
					t.Fatalf("want quota %d: client=%+v totals=%+v today=%d err=%v", want, cl, tot, h.Today, err)
				}
			}
			rpc.counters[key] = original
			check(0)
			delete(rpc.counters, key)
			check(0)
			rpc.counters[key] = original
			check(0)
			rpc.counters[key] += 4
			check(4)
			check(4)
			rpc.counters[key] = 0 // explicit reset, not a missing reading
			check(4)
			rpc.counters[key] = 2
			check(6)
		})
	}
}

func TestPeriodQuotaAutoRenew(t *testing.T) {
	c, rpc := accountingFixture(t, 1)
	const email = "c0@test"
	now := time.Now().Unix()
	if _, err := c.store.DB().Exec(`UPDATE clients SET expiry=? WHERE email=?`, now-3*86400, email); err != nil {
		t.Fatal(err)
	}
	if err := c.store.SetAutoRenew(email, "daily", 1, true); err != nil {
		t.Fatal(err)
	}
	check := func(want int64) {
		t.Helper()
		cl, err := c.store.GetClient(email)
		if err != nil || cl.UsedBytes != want {
			t.Errorf("client=%+v, want quota %d (err=%v)", cl, want, err)
		}
	}
	c.collectTraffic(t.Context())
	check(30)
	c.processRenewals(t.Context(), now)
	check(0)
	c.collectTraffic(t.Context())
	check(0)
	rpc.counters["user>>>c0@test>>>traffic>>>uplink"] = 14
	rpc.counters["user>>>c0@test>>>traffic>>>downlink"] = 26
	c.collectTraffic(t.Context())
	check(10)
	c.collectTraffic(t.Context())
	check(10)
}
