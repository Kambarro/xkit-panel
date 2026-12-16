package systemapi

// Тесты метрик: периоды, дельта кумулятивных счётчиков, даунсэмпл, контракт
// /api/metrics (трафик = дельта, сброс счётчика не даёт минус).

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestPeriodSeconds(t *testing.T) {
	cases := map[string]int{"5m": 300, "15m": 900, "1h": 3600, "6h": 21600, "12h": 43200,
		"24h": 86400, "1d": 86400, "7d": 604800, "1w": 604800, "30d": 2592000,
		"900": 900, "": 3600, "мусор": 3600}
	for in, want := range cases {
		if got := PeriodSeconds(in); got != want {
			t.Errorf("PeriodSeconds(%q)=%d, want %d", in, got, want)
		}
	}
}

func TestCounterDeltaHandlesReset(t *testing.T) {
	samples := []store.MetricSample{{NetRx: 100}, {NetRx: 150}, {NetRx: 20}, {NetRx: 70}}
	got := CounterDelta(samples, func(m store.MetricSample) int64 { return m.NetRx })
	// +50 (150-100), сброс 150→20 даёт 0, затем +50 (70-20)
	if got != 100 {
		t.Fatalf("CounterDelta=%d, want 100", got)
	}
	if CounterDelta(nil, func(m store.MetricSample) int64 { return m.NetRx }) != 0 {
		t.Fatal("пустой срез должен давать 0")
	}
}

func TestDownsampleNeverExceedsCap(t *testing.T) {
	// нечётные размеры: 500→200 раньше давало 250 точек
	for _, n := range []int{401, 500, 1001} {
		samples := make([]store.MetricSample, n)
		if got := len(Downsample(samples, 200)); got > 200 {
			t.Errorf("len=%d: точек %d, want <= 200", n, got)
		}
	}
}

func TestDownsampleCaps(t *testing.T) {
	samples := make([]store.MetricSample, 1000)
	for i := range samples {
		samples[i] = store.MetricSample{CPUPct: float64(i)}
	}
	if got := len(Downsample(samples, 200)); got > 200 {
		t.Fatalf("точек %d, want <= 200", got)
	}
	short := samples[:50]
	if got := len(Downsample(short, 200)); got != 50 {
		t.Fatalf("короткий срез обрезан: %d, want 50", got)
	}
}

func TestDiskHistoryAfterUpgrade(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Now().Unix()
	for i := range 402 {
		m := store.MetricSample{Ts: now - int64(401-i)*5, NetTx: int64(i)}
		if i >= 400 {
			used, total := float64(i-400), 10.
			m.DiskUsedGB, m.DiskTotalGB = &used, &total
		}
		if err = st.AddMetric(m); err != nil {
			t.Fatal(err)
		}
	}
	w := httptest.NewRecorder()
	New(Deps{Store: st}).MetricsHistory(w, httptest.NewRequest(http.MethodGet, "/api/metrics?period=1h", nil))
	var d struct {
		Disk  []store.MetricSample `json:"disk_graph"`
		Avg   float64              `json:"disk_avg_gb"`
		Max   float64              `json:"disk_max_gb"`
		Total float64              `json:"disk_total_gb"`
		Tx    int64                `json:"traffic_tx_bytes"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.Tx != 401 || d.Avg != .5 || d.Max != 1 || d.Total != 10 || len(d.Disk) != 2 || d.Disk[0].Ts != now-5 || d.Disk[1].Ts != now {
		t.Fatalf("history: %+v", d)
	}
}

func TestMetricsHistoryAggregates(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer st.Close()
	now := time.Now().Unix()
	// Keep samples safely inside the 5m window; avoid a flaky exact-cutoff boundary.
	for _, s := range []store.MetricSample{
		{Ts: now - 240, CPUPct: 10, RAMMB: 100, Online: 2, NetRx: 1000, NetTx: 500},
		{Ts: now - 180, CPUPct: 30, RAMMB: 200, Online: 4, NetRx: 3000, NetTx: 1500},
		{Ts: now - 120, CPUPct: 20, RAMMB: 150, Online: 3, NetRx: 6000, NetTx: 2500},
	} {
		if err := st.AddMetric(s); err != nil {
			t.Fatalf("AddMetric: %v", err)
		}
	}
	a := New(Deps{Store: st, Version: "t"})
	w := httptest.NewRecorder()
	a.MetricsHistory(w, httptest.NewRequest(http.MethodGet, "/api/metrics?period=5m", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d", w.Code)
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("json: %v (%s)", err, w.Body.String())
	}
	if resp["samples"].(float64) != 3 {
		t.Fatalf("samples=%v, want 3", resp["samples"])
	}
	// rx: 1000→3000 (+2000), 3000→6000 (+3000) = 5000; tx: 500→1500 (+1000), 1500→2500 (+1000) = 2000
	if resp["traffic_rx_bytes"].(float64) != 5000 || resp["traffic_tx_bytes"].(float64) != 2000 {
		t.Fatalf("трафик посчитан неверно: rx=%v tx=%v", resp["traffic_rx_bytes"], resp["traffic_tx_bytes"])
	}
	if resp["traffic_total_bytes"].(float64) != 7000 {
		t.Fatalf("total=%v, want 7000", resp["traffic_total_bytes"])
	}
	if resp["cpu_max"].(float64) != 30 || resp["ram_max_mb"].(float64) != 200 {
		t.Fatalf("агрегаты max неверны: %v", resp)
	}
}
