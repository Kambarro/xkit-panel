package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// TestDashboardFailClosedOnAssignmentsError — при ошибке AssignmentsByAllNodes
// дашборд не показывает ложные нули: clients_na=true + событие error (задача 1.2.4 #3).
func TestDashboardFailClosedOnAssignmentsError(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: "node-1", Name: "N1", Host: "n1.example.com", Tunnel: "ws-tls", Health: "alive", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// сломаем assignments-запрос: дропнем таблицу → AssignmentsByAllNodes вернёт ошибку,
	// но AllNodesFull (nodes) останется рабочим → нода попадёт в вывод с clients_na=true.
	if _, err := st.DB().Exec(`DROP TABLE assignments`); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(st, nil, "test", "vpn.example.com")
	rec := httptest.NewRecorder()
	srv.dashboard(rec, httptest.NewRequest(http.MethodGet, "/api/dashboard", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard code=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"clients_na":true`) {
		t.Fatalf("dashboards не выставил clients_na при ошибке назначений: %s", body)
	}
	// событие error о провале загрузки назначений
	events, _ := st.RecentEvents(20)
	foundErr := false
	for _, e := range events {
		if e["kind"] == "dashboard" && e["severity"] == "error" {
			foundErr = true
		}
	}
	if !foundErr {
		t.Fatal("нет dashboard error-события о провале назначений")
	}
}

// TestDashboardShowsRealClientsWhenOK — без ошибки clients_na отсутствует,
// реальные числа клиентов показываются (не 0 для назначенной ноды).
func TestDashboardShowsRealClientsWhenOK(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: "node-1", Name: "N1", Host: "n1.example.com", Tunnel: "ws-tls", Health: "alive", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertClient(store.Client{Email: "c@test.ru", UUID: "u1", SubID: "s1", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	st.SetAssignment(store.Assignment{Email: "c@test.ru", Country: "DE", NodeID: "node-1", RuleTag: "r1", Status: "sticky"})
	srv := NewServer(st, nil, "test", "vpn.example.com")
	rec := httptest.NewRecorder()
	srv.dashboard(rec, httptest.NewRequest(http.MethodGet, "/api/dashboard", nil))
	var resp struct {
		Nodes []struct {
			ID        string `json:"id"`
			Clients   int    `json:"clients"`
			ClientsNA bool   `json:"clients_na"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Nodes) != 1 || resp.Nodes[0].ID != "node-1" {
		t.Fatalf("nodes: %+v", resp.Nodes)
	}
	if resp.Nodes[0].ClientsNA {
		t.Error("clients_na=true без ошибки назначений")
	}
	if resp.Nodes[0].Clients != 1 {
		t.Errorf("clients=%d, want 1", resp.Nodes[0].Clients)
	}
}
