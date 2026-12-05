package systemapi

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestNetworkHistoryPreservesNativePeaksAndVolume(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "net.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	start := time.Now().Unix() - 230*30
	var rx, tx int64
	for i := 0; i <= 220; i++ {
		if i == 85 {
			rx += 750_000_000
		} // 200 Mbit/s over the native 30-second interval.
		if i == 86 {
			tx += 375_000_000
		} // 100 Mbit/s in the opposite direction.
		if err := st.AddMetric(store.MetricSample{Ts: start + int64(i)*30, NetRx: rx, NetTx: tx}); err != nil {
			t.Fatal(err)
		}
	}
	w := httptest.NewRecorder()
	New(Deps{Store: st}).MetricsHistory(w, httptest.NewRequest("GET", "/api/metrics?period=24h&network=1", nil))
	var got struct {
		Network []struct {
			Ts      int64   `json:"ts"`
			Seconds float64 `json:"seconds"`
			Rx      float64 `json:"rx_bps"`
			Tx      float64 `json:"tx_bps"`
		} `json:"network_graph"`
		Volume int64 `json:"traffic_total_bytes"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	var rxPeak, txPeak bool
	for _, p := range got.Network {
		rxPeak = rxPeak || (p.Ts == start+85*30 && p.Seconds == 30 && p.Rx == 25_000_000 && p.Tx == 0)
		txPeak = txPeak || (p.Ts == start+86*30 && p.Seconds == 30 && p.Tx == 12_500_000 && p.Rx == 0)
	}
	if !rxPeak || !txPeak || len(got.Network) > 400 || got.Volume != rx+tx {
		t.Fatalf("rxPeak=%v txPeak=%v samples=%d volume=%d", rxPeak, txPeak, len(got.Network), got.Volume)
	}
}

func TestNetworkHistoryKeepsFiveSecondPeaksAtEveryDashboardScale(t *testing.T) {
	until := int64(1_800_000_000)
	rx := store.NetworkSample{Ts: until - 65, Seconds: 5, Rx: 25_000_000, Tx: 5_000_000}
	tx := store.NetworkSample{Ts: until - 60, Seconds: 5, Rx: 8_000_000, Tx: 31_250_000}
	last := store.NetworkSample{Ts: until - 5, Seconds: 5, Rx: 1, Tx: 2}
	for _, period := range []string{"24h", "7d", "30d"} {
		t.Run(period, func(t *testing.T) {
			since := until - int64(PeriodSeconds(period))
			points := []store.NetworkSample{{Ts: since - 1, Seconds: 5, Rx: 1e9}}
			for at := until - 400*60; at < rx.Ts; at += 60 {
				points = append(points, store.NetworkSample{Ts: at, Seconds: 5, Rx: 1000, Tx: 2000})
			}
			points = append(points, rx, tx, last)
			got := networkGraph(nil, points, since, until)
			if len(got) > 401 || len(got) < 3 || got[len(got)-3] != rx || got[len(got)-2] != tx || got[len(got)-1] != last {
				t.Fatalf("points=%d, wanted both peaks and latest at %s", len(got), period)
			}
			for i, p := range got {
				if p.Ts < since || p.Ts > until || i > 0 && got[i-1].Ts >= p.Ts {
					t.Fatalf("point out of range or order: %+v", p)
				}
			}
		})
	}
}
