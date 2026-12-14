package balancer

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

type accountingStats struct {
	statscmd.StatsServiceClient
	counters map[string]int64
	failures map[string]bool
	calls    int
}

func (s *accountingStats) QueryStats(_ context.Context, req *statscmd.QueryStatsRequest, _ ...grpc.CallOption) (*statscmd.QueryStatsResponse, error) {
	s.calls++
	if req.Reset_ {
		panic("accounting must not reset counters")
	}
	if s.failures[req.Pattern] {
		return nil, errors.New("stats unavailable")
	}
	resp := new(statscmd.QueryStatsResponse)
	for name, v := range s.counters {
		if strings.Contains(name, req.Pattern) {
			resp.Stat = append(resp.Stat, &statscmd.Stat{Name: name, Value: v})
		}
	}
	return resp, nil
}

func accountingFixture(t testing.TB, n int) (*Controller, *accountingStats) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "accounting.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	rpc := &accountingStats{counters: map[string]int64{}, failures: map[string]bool{}}
	for i := 0; i < n; i++ {
		email := fmt.Sprintf("c%d@test", i)
		cl := testClient(email, "NL", 1)
		cl.UUID = email
		if err := s.UpsertClient(cl); err != nil {
			t.Fatal(err)
		}
		rpc.counters["user>>>"+email+">>>traffic>>>uplink"] = 10
		rpc.counters["user>>>"+email+">>>traffic>>>downlink"] = 20
	}
	return NewController(s, &xray.Client{Stats: rpc}), rpc
}

func TestAccountingBulk(t *testing.T) {
	c, rpc := accountingFixture(t, 2)
	up := "user>>>c0@test>>>traffic>>>uplink"
	down := "user>>>c0@test>>>traffic>>>downlink"
	rpc.counters["outbound>>>c0@test>>>traffic>>>uplink"] = 500
	c.collectTraffic(t.Context())
	if rpc.calls != 1 {
		t.Fatalf("got %d RPC, want 1", rpc.calls)
	}
	check := func(email string, up, down, lastUp, lastDown, quota int64) {
		t.Helper()
		tot := c.store.GetTrafficTotal("client", email)
		cl, err := c.store.GetClient(email)
		if err != nil || cl == nil || tot == nil || tot.UpBytes != up || tot.DownBytes != down || tot.LastUp != lastUp || tot.LastDown != lastDown || cl.UsedBytes != quota {
			t.Fatalf("%s: total=%+v client=%+v err=%v", email, tot, cl, err)
		}
	}
	check("c0@test", 10, 20, 10, 20, 30)
	check("c1@test", 10, 20, 10, 20, 30)
	delete(rpc.counters, down)
	rpc.counters[up] = 2
	c.collectTraffic(t.Context())
	check("c0@test", 12, 20, 2, 0, 30)
	rpc.counters[down] = 40
	rpc.failures["user>>>"] = true
	rpc.failures[up] = true
	rpc.counters[up] = 7
	c.collectTraffic(t.Context())
	check("c0@test", 12, 60, 2, 40, 42)
	delete(rpc.failures, "user>>>")
	c.collectTraffic(t.Context())
	check("c0@test", 17, 60, 7, 40, 47)
}

func BenchmarkAccountingTick(b *testing.B) {
	c, rpc := accountingFixture(b, 100)
	for b.Loop() {
		c.collectTraffic(b.Context())
	}
	b.ReportMetric(float64(rpc.calls)/float64(b.N), "RPC/op")
}
