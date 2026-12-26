package api

// Дашборд v2: KPI и строки нод считает сервер, UI не склеивает эндпоинты.
// Проверяем агрегаты, которые рисует новый дашборд.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDashboardMasterRent(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "vpn.example.com")
	for _, tc := range []struct {
		raw  string
		want int64
	}{{"1800000000", 1800000000}, {"-1", 0}, {"bad", 0}, {"", 0}} {
		if err := st.SetSetting("master_expiry", tc.raw); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		srv.dashboard(rec, httptest.NewRequest("GET", "/api/dashboard", nil))
		var data struct {
			Expiry *int64 `json:"master_expiry"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil || data.Expiry == nil || *data.Expiry != tc.want {
			t.Fatalf("master_expiry %q: want %d, response %d", tc.raw, tc.want, rec.Code)
		}
	}
}

func TestDashboardCarriesKPIAggregates(t *testing.T) {
	st := testStoreAPI(t)
	now := time.Now().Unix()
	// один клиент истекает через 3 дня (входит в ≤7), один через 30 (нет),
	// один уже истёк (не считается).
	for _, c := range []store.Client{
		{Email: "soon@test.ru", UUID: "u1", SubID: "s1", Enabled: true, Expiry: now + 3*86400},
		{Email: "later@test.ru", UUID: "u2", SubID: "s2", Enabled: true, Expiry: now + 30*86400},
		{Email: "past@test.ru", UUID: "u3", SubID: "s3", Enabled: true, Expiry: now - 86400},
	} {
		if err := st.UpsertClient(c); err != nil {
			t.Fatal(err)
		}
	}
	for _, ib := range []store.Inbound{
		{Tag: "vless-reality", Protocol: "vless", Port: 443, Network: "tcp", Security: "reality", Enabled: true, InSub: true},
		{Tag: "preset-ws-tls", Protocol: "vless", Port: 8445, Network: "ws", Security: "tls", Enabled: true, InSub: true},
		{Tag: "preset-off", Protocol: "vless", Port: 8446, Network: "ws", Security: "tls", Enabled: false},
		{Tag: "api-in", Protocol: "dokodemo-door", Port: 62789, Enabled: true},
	} {
		if err := st.UpsertInbound(ib); err != nil {
			t.Fatal(err)
		}
	}
	st.AddEvent("test", "ok", "свежее событие", "{}")

	srv := NewServer(st, nil, "test", "vpn.example.com")
	rec := httptest.NewRecorder()
	srv.dashboard(rec, httptest.NewRequest(http.MethodGet, "/api/dashboard", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		ClientsTotal    int `json:"clients_total"`
		ClientsExpiring int `json:"clients_expiring_7d"`
		ProtocolsCount  int `json:"protocols_count"`
		Events24h       int `json:"events_24h"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.ClientsTotal != 3 {
		t.Errorf("clients_total=%d, want 3", resp.ClientsTotal)
	}
	if resp.ClientsExpiring != 1 {
		t.Errorf("clients_expiring_7d=%d, want 1 (только срок в пределах 7 дней)", resp.ClientsExpiring)
	}
	if resp.ProtocolsCount != 2 {
		t.Errorf("protocols_count=%d, want 2 (включённые пользовательские inbound)", resp.ProtocolsCount)
	}
	if resp.Events24h < 1 {
		t.Errorf("events_24h=%d, want >=1", resp.Events24h)
	}
}

func TestDashboardNodeCarriesQualityAndTraffic(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: "node-1", Name: "N1", Host: "n1.example.com", Tunnel: "ws-tls", Health: "alive", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// latency/quality пишутся пробником отдельно (SetNodeQuality), не UpsertNode.
	if err := st.SetNodeQuality("node-1", 42, 99.5, 92); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(st, nil, "test", "vpn.example.com")
	rec := httptest.NewRecorder()
	srv.dashboard(rec, httptest.NewRequest(http.MethodGet, "/api/dashboard", nil))
	var resp struct {
		Nodes []struct {
			LatencyMs float64 `json:"latency_ms"`
			Quality   float64 `json:"quality_score"`
			Capacity  int     `json:"capacity"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Nodes) != 1 {
		t.Fatalf("nodes=%d", len(resp.Nodes))
	}
	if resp.Nodes[0].LatencyMs != 42 || resp.Nodes[0].Quality != 92 {
		t.Fatalf("node metrics: latency=%v quality=%v", resp.Nodes[0].LatencyMs, resp.Nodes[0].Quality)
	}
	if got, want := resp.Nodes[0].Capacity, st.BalancerSettings().DefaultCapacity; got != want || got <= 0 {
		t.Fatalf("effective node capacity=%d, want %d", got, want)
	}
}
func TestCascadeZeroUptimeNotReplacedByOldRating(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "lab.invalid")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(st.UpsertNode(store.Node{ID: "node-1", Name: "lab", Enabled: true, Health: "degraded"}))
	must(st.SetNodeQuality("node-1", 0, 98, 0))
	must(st.AddNodeSample(store.NodeSample{NodeID: "node-1", Ts: time.Now().Unix() - 10}))
	w := httptest.NewRecorder()
	srv.nodesQualityAll(w, httptest.NewRequest(http.MethodGet, "/api/nodes/quality/all?period=1h", nil))
	var got struct {
		Nodes []struct {
			Uptime float64 `json:"uptime_pct"`
		} `json:"nodes"`
	}
	must(json.Unmarshal(w.Body.Bytes(), &got))
	if len(got.Nodes) != 1 || got.Nodes[0].Uptime != 0 {
		t.Fatal("displayed legacy uptime during outage", got.Nodes)
	}
	must(st.StartCascadeHistory(time.Now().Unix()))
	w = httptest.NewRecorder()
	srv.dashboard(w, httptest.NewRequest(http.MethodGet, "/api/dashboard", nil))
	var dash struct {
		Nodes []struct {
			At int64 `json:"quality_at"`
		} `json:"nodes"`
	}
	must(json.Unmarshal(w.Body.Bytes(), &dash))
	if len(dash.Nodes) != 1 || dash.Nodes[0].At != 0 {
		t.Fatal("legacy result presented as fresh", dash.Nodes)
	}
}
