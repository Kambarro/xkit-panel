package systemapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/sysinfo"
)

func TestNetworkRateUsesRealDurationAndIgnoresNewAndResetCounters(t *testing.T) {
	start := time.Unix(100, 0)
	end := start.Add(5200 * time.Millisecond)
	prev := map[string]sysinfo.NetCounters{"eth0": {Rx: 100, Tx: 200}, "reset": {Rx: 80, Tx: 90}}
	curr := map[string]sysinfo.NetCounters{"eth0": {Rx: 130_000_100, Tx: 65_000_200}, "reset": {Rx: 4, Tx: 6}, "new": {Rx: 1e12, Tx: 1e12}}
	p, ok := networkRate(prev, curr, start, end)
	if !ok || p.Ts != end.Unix() || p.Seconds != 5.2 || p.Rx != 25_000_000 || p.Tx != 12_500_000 {
		t.Fatalf("rate: %+v valid=%v", p, ok)
	}
	if _, ok := networkRate(prev, curr, start, start.Add(time.Minute)); ok {
		t.Fatal("accepted rate across a sampling gap")
	}
	if _, ok := networkRate(prev, nil, start, end); ok {
		t.Fatal("accepted missing counters")
	}
}

func TestNetworkStoreRetainsPairedDirectionalPeaksAndLatest(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "net.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	start := time.Now().Unix()/60*60 - 60
	rx := store.NetworkSample{Ts: start + 5, Seconds: 5, Rx: 25_000_000, Tx: 5_000_000}
	tx := store.NetworkSample{Ts: start + 10, Seconds: 5, Rx: 8_000_000, Tx: 12_500_000}
	latest := store.NetworkSample{Ts: start + 15, Seconds: 5, Rx: 1, Tx: 2}
	for _, sample := range []store.NetworkSample{rx, tx, latest} {
		if err := st.AddNetworkSample(sample); err != nil {
			t.Fatal(err)
		}
	}
	points, err := st.NetworkSamples(start, start+60)
	if err != nil || len(points) != 3 || points[0] != rx || points[1] != tx || points[2] != latest {
		t.Fatalf("stored points: %+v (%v)", points, err)
	}
	got, err := st.LatestNetworkSample(start + 20)
	if err != nil || got == nil || *got != latest {
		t.Fatalf("latest: %+v (%v)", got, err)
	}
	got, err = st.LatestNetworkSample(start + 40)
	if err != nil || got != nil {
		t.Fatalf("stale latest: %+v (%v)", got, err)
	}
	legacy := []store.MetricSample{{Ts: start - 60}, {Ts: start - 30, NetRx: 30}, {Ts: start + 30, NetRx: 3_000_000_000}}
	graph := networkGraph(legacy, points, start-90, start+90)
	if len(graph) != 4 || graph[0].Seconds != 30 || graph[1] != rx || graph[2] != tx || graph[3] != latest {
		t.Fatalf("mixed history: %+v", graph)
	}
	w := httptest.NewRecorder()
	New(Deps{Store: st}).MetricsHistory(w, httptest.NewRequest("GET", "/api/metrics?network=recent", nil))
	var response struct {
		Points []store.NetworkSample `json:"network_graph"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil || len(response.Points) != 3 || response.Points[2] != latest {
		t.Fatalf("recent endpoint: %s (%v)", w.Body.String(), err)
	}
}

func TestNetworkSamplerPublishesWithoutAnyHTTPRequest(t *testing.T) {
	counters, err := sysinfo.NetDevCounters()
	if err != nil || len(counters) == 0 {
		t.Skip("no monitored network interfaces on the test host")
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "net.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*networkInterval)
	done := make(chan struct{})
	go func() {
		defer close(done)
		SampleNetwork(ctx, st)
	}()
	defer func() { cancel(); <-done }()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("no network observation persisted without HTTP polling")
		case <-ticker.C:
			p, err := st.LatestNetworkSample(time.Now().Unix())
			if err != nil {
				t.Fatal(err)
			}
			if p != nil {
				if p.Seconds < 4 || p.Seconds > 10 || p.Rx < 0 || p.Tx < 0 {
					t.Fatalf("invalid observation: %+v", p)
				}
				return
			}
		}
	}
}
