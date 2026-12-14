package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

func TestDashboardAndClientsShareObservedActivity(t *testing.T) {
	st := testStoreAPI(t)
	for _, c := range []store.Client{{Email: "a@test", UUID: "a", SubID: "a", Enabled: true}, {Email: "b@test", UUID: "b", SubID: "b", Enabled: false}, {Email: "c@test", UUID: "c", SubID: "c", Enabled: true}} {
		if err := st.UpsertClient(c); err != nil {
			t.Fatal(err)
		}
	}
	s := NewServer(st, nil, "test", "test.local")
	now := time.Now()
	s.activity.Observe(now.Add(-3*time.Second), []*statscmd.Stat{{Name: "user>>>a@test>>>traffic>>>uplink", Value: 100}}, nil)
	s.activity.Observe(now, []*statscmd.Stat{{Name: "user>>>a@test>>>traffic>>>uplink", Value: 120}}, nil)
	requests := map[string]any{}
	for _, path := range []string{"/api/clients", "/api/clients/activity", "/api/dashboard"} {
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		var result any
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body.String())
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		requests[path] = result
	}
	list := requests["/api/clients"].([]any)
	live := requests["/api/clients/activity"].(map[string]any)
	snapshots := live["clients"].(map[string]any)
	for i, want := range []string{"active", "disabled", "unknown"} {
		c := list[i].(map[string]any)
		status, ok := c["activity"].(map[string]any)
		if !ok || status["state"] != want {
			t.Fatalf("client %s: activity=%v, want %s", c["email"], status, want)
		}
		if got := snapshots[c["email"].(string)].(map[string]any)["state"]; got != want {
			t.Fatalf("snapshot: %v, want %s", got, want)
		}
	}
	if d := requests["/api/dashboard"].(map[string]any); d["clients_active"] != float64(1) || d["clients_activity_known"] != float64(1) || d["clients_activity_unknown"] != float64(1) {
		t.Fatalf("dashboard activity: %+v", d)
	}
	if live["clients_active"] != float64(1) || live["clients_activity_known"] != float64(1) || live["clients_activity_unknown"] != float64(1) {
		t.Fatalf("live activity summary: %+v", live)
	}
}

func TestActivityReusesOnlyRecentAccountingMeasurement(t *testing.T) {
	for _, age := range []time.Duration{time.Second, 4 * time.Second} {
		t.Run(age.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				stub := &activityStatsStub{requests: make(chan *statscmd.QueryStatsRequest, 8)}
				s := &Server{xray: &xray.Client{Stats: stub}}
				at := time.Now()
				s.activity.Observe(at.Add(-time.Second), []*statscmd.Stat{{Name: "user>>>a@test>>>traffic>>>uplink", Value: 1}}, nil)
				if _, err := s.xray.UserTrafficCounters(t.Context()); err != nil {
					t.Fatal(err)
				}
				time.Sleep(age)
				stop := s.StartClientActivity(t.Context())
				synctest.Wait()
				stop()
				calls, wantAt := 1, at
				if age >= 3*time.Second {
					calls, wantAt = 2, time.Now()
				}
				t.Logf("accounting + display: %d RPC", len(stub.requests))
				if got := s.activity.Snapshot(time.Now()).ForClient("a@test", true); got.LastActiveAt != wantAt.Unix() || len(stub.requests) != calls {
					t.Fatalf("status=%+v calls=%d, want measured=%v calls=%d", got, len(stub.requests), wantAt, calls)
				}
				if _, err := s.xray.UserTrafficCounters(t.Context()); err != nil || len(stub.requests) != calls+1 {
					t.Fatalf("accounting reused display: err=%v calls=%d", err, len(stub.requests))
				}
			})
		})
	}
}

type activityStatsStub struct {
	statscmd.StatsServiceClient
	requests chan *statscmd.QueryStatsRequest
	count    atomic.Int64
}

func (s *activityStatsStub) QueryStats(ctx context.Context, req *statscmd.QueryStatsRequest, _ ...grpc.CallOption) (*statscmd.QueryStatsResponse, error) {
	select {
	case s.requests <- req:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return &statscmd.QueryStatsResponse{Stat: []*statscmd.Stat{{Name: "user>>>a@test>>>traffic>>>uplink", Value: s.count.Add(50)}}}, nil
}

func TestActivitySamplerUsesBulkCounterWithoutReset(t *testing.T) {
	stub := &activityStatsStub{requests: make(chan *statscmd.QueryStatsRequest, 4)}
	s := NewServer(testStoreAPI(t), &xray.Client{Stats: stub}, "test", "test.local")
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	defer s.StartClientActivity(ctx)()
	for i := 0; i < 2; i++ {
		select {
		case req := <-stub.requests:
			if req.Pattern != ">>>traffic>>>" || req.Reset_ {
				t.Fatalf("unexpected query: pattern=%q reset=%v", req.Pattern, req.Reset_)
			}
		case <-ctx.Done():
			t.Fatal("no background sample")
		}
	}
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		if got := s.activity.Snapshot(time.Now()).ForClient("a@test", true); got.State == "active" && got.LastActiveAt > 0 {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("traffic growth not reported")
		case <-ticker.C:
		}
	}
}
