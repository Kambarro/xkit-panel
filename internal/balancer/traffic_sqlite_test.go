package balancer

import (
	"context"
	"testing"
	"time"

	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

// Model a committed change after EnabledClients, before the snapshot returns.
type editingStats struct {
	*accountingStats
	edit func()
}

func (s editingStats) QueryStats(ctx context.Context, r *statscmd.QueryStatsRequest, o ...grpc.CallOption) (*statscmd.QueryStatsResponse, error) {
	s.edit()
	return s.accountingStats.QueryStats(ctx, r, o...)
}

func TestAccountingStaleClientSnapshot(t *testing.T) {
	c, rpc := accountingFixture(t, 3)
	c.collectTraffic(t.Context())
	rpc.counters["user>>>c0@test>>>traffic>>>uplink"] = 50
	c.xray.Stats = editingStats{rpc, func() {
		_, err := c.store.DB().Exec(`UPDATE clients SET used_bytes=0,expiry=expiry+86400 WHERE email='c0@test'; DELETE FROM clients WHERE email='c1@test'; UPDATE clients SET uuid='new',sub_id='new', used_bytes=0 WHERE email='c2@test'`)
		if err != nil {
			t.Fatal(err)
		}
		c.store.DeleteTrafficTotal("client", "c1@test")
		c.store.DeleteTrafficTotal("client", "c2@test")
	}}
	c.collectTraffic(t.Context())
	cl, err := c.store.GetClient("c0@test")
	if err != nil || cl.UsedBytes != 0 {
		t.Errorf("stale quota: %+v %v", cl, err)
	}
	if got := c.store.GetTrafficTotal("client", "c0@test"); got.Total() != 70 {
		t.Errorf("lost lifetime delta: %+v", got)
	}
	for _, id := range []string{"c1@test", "c2@test"} {
		if got := c.store.GetTrafficTotal("client", id); got != nil {
			t.Errorf("resurrected %s: %+v", id, got)
		}
	}
}

func TestAccountingNoReadingPreservesRenewal(t *testing.T) {
	c, rpc := accountingFixture(t, 1)
	c.collectTraffic(t.Context())
	if err := c.store.SetAutoRenew("c0@test", "daily", 1, true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.ApplyRenewal("c0@test", time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"user>>>", "user>>>c0@test>>>traffic>>>uplink", "user>>>c0@test>>>traffic>>>downlink"} {
		rpc.failures[name] = true
	}
	c.collectTraffic(t.Context())
	cl, err := c.store.GetClient("c0@test")
	if err != nil || cl.UsedBytes != 0 {
		t.Fatalf("no counters available, quota restored: %v %v", cl.UsedBytes, err)
	}
}

// Exercise report baselines independently of period-quota policy.
func TestAccountingRenewalRecoveryReports(t *testing.T) {
	c, rpc := accountingFixture(t, 1)
	const email = "c0@test"
	const up = "user>>>c0@test>>>traffic>>>uplink"
	const down = "user>>>c0@test>>>traffic>>>downlink"
	c.collectTraffic(t.Context())
	if err := c.store.SetAutoRenew(email, "daily", 1, true); err != nil {
		t.Fatal(err)
	}
	if _, err := c.store.ApplyRenewal(email, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	check := func(stage string, wantUp, wantDown int64) {
		t.Helper()
		c.collectTraffic(t.Context())
		tot := c.store.GetTrafficTotal("client", email)
		h := c.store.AllTrafficPeriods("client")[email]
		if tot == nil || tot.UpBytes != wantUp || tot.DownBytes != wantDown || h.TodayUp != wantUp || h.TodayDown != wantDown {
			t.Fatalf("%s: lifetime=%+v hourly=%+v", stage, tot, h)
		}
	}
	rpc.failures = map[string]bool{"user>>>": true, up: true, down: true}
	check("outage", 10, 20)
	clear(rpc.failures)
	check("recovery unchanged", 10, 20)
	rpc.counters[up] = 14
	rpc.counters[down] = 26
	check("growth", 14, 26)
	rpc.failures["user>>>"] = true
	rpc.failures[up] = true
	rpc.counters[up] = 17
	rpc.counters[down] = 28
	check("partial", 14, 28)
	clear(rpc.failures)
	check("recovered uplink", 17, 28)
	// Both counters start again below their last samples, as on a core restart.
	rpc.counters[up] = 1
	rpc.counters[down] = 2
	check("restart", 18, 30)
}

func TestAccountingHeartbeatWrites(t *testing.T) {
	c, _ := accountingFixture(t, 3)
	c.collectTraffic(t.Context())
	db := c.store.DB()
	state := func() (now, n int64) {
		t.Helper()
		if err := db.QueryRow(`SELECT unixepoch(),total_changes()`).Scan(&now, &n); err != nil {
			t.Fatal(err)
		}
		return
	}
	for i := 0; i < 5; i++ {
		if _, err := db.Exec(`UPDATE traffic_totals SET updated_at=1`); err != nil {
			t.Fatal(err)
		}
		start, before := state()
		c.collectTraffic(t.Context())
		_, mid := state()
		c.collectTraffic(t.Context())
		end, after := state()
		if start != end {
			continue
		}
		t.Logf("unchanged tick: %d rows with old timestamp, %d within same second", mid-before, after-mid)
		if mid-before != 3 || after != mid {
			t.Fatal("unexpected write count")
		}
		var count int
		if err := db.QueryRow(`SELECT count(*) FROM traffic_totals WHERE updated_at=?`, start).Scan(&count); err != nil || count != 3 {
			t.Fatalf("heartbeat: %d %v", count, err)
		}
		return
	}
	t.Fatal("could not measure two ticks in one second")
}
