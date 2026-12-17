package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

func TestManagedFlowAccounting(t *testing.T) {
	st := countFixtureAPI(t)
	const email = "u1@count.test"
	addr := netip.MustParseAddr("10.0.0.2")
	if err := st.UpsertAWGPeer(store.AWGPeer{Email: email, Address: addr.String() + "/32", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	xc := &xray.Client{Stats: onlineStatsStub{}}
	s := NewServer(st, xc, "test", "count.test")
	var last context.CancelFunc
	for _, id := range []string{"first", "second"} {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		user, err := s.managedFlowUser(ctx, addr)
		if err != nil || user != email {
			t.Fatalf("%s: %v %v", id, user, err)
		}
		if id == "first" {
			cancel()
		} else {
			last = cancel
		}
	}
	if !s.onlineSample(t.Context())[email] {
		t.Fatal("managed flow absent")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if _, err := s.managedFlowUser(ctx, netip.MustParseAddr("10.0.0.3")); err == nil {
		t.Fatal("missing peer was counted")
	}
	xc.Stats = onlineStatsStub{users: []string{email}}
	if sample := s.onlineSample(t.Context()); len(sample) != 1 || !sample[email] {
		t.Fatalf("double count: %v", sample)
	}
	xc.Stats = onlineStatsStub{}
	last()
	deadline := time.Now().Add(time.Second)
	for s.onlineSample(t.Context())[email] {
		if time.Now().After(deadline) {
			t.Fatal("closed flows retained")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestBalancerViewExcludesDisabledFromAlive(t *testing.T) {
	st := countFixtureAPI(t)
	if _, err := st.DB().Exec(`UPDATE nodes SET enabled=0 WHERE country='NL'`); err != nil {
		t.Fatal(err)
	}
	s := NewServer(st, nil, "test", "count.test")
	w := httptest.NewRecorder()
	s.balancerView(w, httptest.NewRequest("GET", "/api/balancer", nil))
	var v struct {
		Countries []struct {
			Country      string
			Alive, Total int
			Nodes        []struct{ ID string }
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatal(w.Body)
	}
	for _, c := range v.Countries {
		if c.Country == "NL" {
			if len(c.Nodes) != 1 || c.Nodes[0].ID != "node-nl-1" {
				t.Fatalf("missing node link target: %+v", c.Nodes)
			}
			if c.Total != 1 || c.Alive != 0 {
				t.Fatalf("disabled counted as eligible: %+v", c)
			}
			return
		}
	}
	t.Fatal("country missing")
}

func TestOnlineCapacityAcrossViews(t *testing.T) {
	st := countFixtureAPI(t)
	type node struct {
		Name    string `json:"name"`
		Clients int    `json:"clients"`
		Online  *int   `json:"online_clients"`
		Load    *int   `json:"load"`
	}
	for _, tc := range []struct {
		name string
		xr   *xray.Client
		want int
	}{
		{"known", &xray.Client{Stats: onlineStatsStub{users: []string{"user>>>u1@count.test>>>online", "u1@count.test", "unknown"}}}, 1},
		{"empty", &xray.Client{Stats: onlineStatsStub{}}, 0},
		{"unknown", nil, -1},
	} {
		s := NewServer(st, tc.xr, "test", "count.test")
		for path, h := range map[string]http.HandlerFunc{"/api/dashboard": s.dashboard, "/api/balancer": s.balancerView, "/api/nodes/quality/all": s.nodesAPI().QualityAll} {
			t.Run(tc.name+path, func(t *testing.T) {
				w := httptest.NewRecorder()
				h(w, httptest.NewRequest("GET", path, nil))
				var resp struct {
					Nodes     []node
					Countries []struct{ Nodes []node }
				}
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &resp) != nil {
					t.Fatalf("HTTP %d: %s", w.Code, w.Body)
				}
				for _, c := range resp.Countries {
					resp.Nodes = append(resp.Nodes, c.Nodes...)
				}
				for _, n := range resp.Nodes {
					if n.Name != "Node-NL" {
						continue
					}
					if n.Clients != 11 {
						t.Fatalf("lost assignments: %v", n)
					}
					if tc.want < 0 {
						if n.Online != nil || n.Load != nil {
							t.Fatal("unknown load shown as measured")
						}
					} else if n.Online == nil || *n.Online != tc.want || n.Load == nil || *n.Load != tc.want*2 {
						t.Fatalf("expected %d / 50; got %+v", tc.want, n)
					}
					return
				}
				t.Fatal("missing node")
			})
		}
	}
}
