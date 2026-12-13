package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// countFixtureAPI — 13 клиентов, 26 записей (дубль any+NL на той же ноде).
// RAW-счёт завышен: node-nl-1=22, node-de-1=4.
// Актуальный счёт: node-nl-1=11, node-de-1=2.
func countFixtureAPI(t *testing.T) *store.Store {
	t.Helper()
	s := testStoreAPI(t)
	for _, n := range []store.Node{
		{ID: "node-nl-1", Name: "Node-NL", Country: "NL", Host: "nl1.count.test", Tunnel: "ws-tls", Health: "alive", Enabled: true, Capacity: 50},
		{ID: "node-de-1", Name: "Node-DE", Country: "DE", Host: "de1.count.test", Tunnel: "ws-tls", Health: "alive", Enabled: true, Capacity: 50},
	} {
		if err := s.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 13; i++ {
		email := fmt.Sprintf("u%d@count.test", i)
		if err := s.UpsertClient(store.Client{
			Email: email, UUID: fmt.Sprintf("uuid-%d", i), SubID: fmt.Sprintf("sub-%d", i),
			Country: "NL", Enabled: true,
		}); err != nil {
			t.Fatal(err)
		}
		nodeID := "node-nl-1"
		if i >= 12 {
			nodeID = "node-de-1"
		}
		s.SetAssignment(store.Assignment{Email: email, Country: "NL", NodeID: nodeID, RuleTag: "c:" + email + ":NL", Status: "sticky"})
		s.SetAssignment(store.Assignment{Email: email, Country: "any", NodeID: nodeID, RuleTag: "c:" + email + ":any", Status: "sticky"})
	}
	s.DB().Exec(`UPDATE assignments SET updated_at=1000 WHERE country='any'`)
	s.DB().Exec(`UPDATE assignments SET updated_at=2000 WHERE country='NL'`)
	return s
}

// TestDashboardClientsCountNotInflated — dashboard показывает актуальное число
// клиентов (11 на nl-1), а не RAW (22 — дубль any+NL на той же ноде).
func TestDashboardClientsCountNotInflated(t *testing.T) {
	s := countFixtureAPI(t)
	srv := NewServer(s, nil, "test", "count.test")
	rec := httptest.NewRecorder()
	srv.dashboard(rec, httptest.NewRequest(http.MethodGet, "/api/dashboard", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard code=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Nodes []struct {
			ID      string `json:"id"`
			Clients int    `json:"clients"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	byID := map[string]int{}
	for _, n := range resp.Nodes {
		byID[n.ID] = n.Clients
	}
	if got := byID["node-nl-1"]; got != 11 {
		t.Errorf("dashboard node-nl-1: clients=%d, want 11 (не 22 RAW)", got)
	}
	if got := byID["node-de-1"]; got != 2 {
		t.Errorf("dashboard node-de-1: clients=%d, want 2 (не 4 RAW)", got)
	}
}

// TestBalancerViewClientsCountNotInflated — balancerView показывает актуальное
// число клиентов (11 на nl-1), а не RAW (22).
func TestBalancerViewClientsCountNotInflated(t *testing.T) {
	s := countFixtureAPI(t)
	srv := NewServer(s, nil, "test", "count.test")
	rec := httptest.NewRecorder()
	srv.balancerView(rec, httptest.NewRequest(http.MethodGet, "/api/balancer", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("balancerView code=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Countries []struct {
			Country string `json:"country"`
			Nodes   []struct {
				Name    string `json:"name"`
				Clients int    `json:"clients"`
			} `json:"nodes"`
		} `json:"countries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	byName := map[string]int{}
	for _, c := range resp.Countries {
		for _, n := range c.Nodes {
			byName[n.Name] = n.Clients
		}
	}
	if got := byName["Node-NL"]; got != 11 {
		t.Errorf("balancerView Node-NL: clients=%d, want 11 (не 22 RAW)", got)
	}
	if got := byName["Node-DE"]; got != 2 {
		t.Errorf("balancerView Node-DE: clients=%d, want 2 (не 4 RAW)", got)
	}
}
