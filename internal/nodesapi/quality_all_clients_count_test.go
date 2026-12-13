package nodesapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// countFixtureNodesAPI — 13 клиентов, 26 записей (дубль any+NL на той же ноде).
// RAW-счёт завышен: node-nl-1=22, node-de-1=4. Актуальный: 11+2.
func countFixtureNodesAPI(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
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

// TestQualityAllClientsCountNotInflated — QualityAll показывает актуальное
// число клиентов (11 на nl-1), а не RAW (22 — дубль any+NL на той же ноде).
func TestQualityAllClientsCountNotInflated(t *testing.T) {
	s := countFixtureNodesAPI(t)
	a := New(s)
	rec := httptest.NewRecorder()
	a.QualityAll(rec, httptest.NewRequest(http.MethodGet, "/api/nodes/quality/all", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("QualityAll code=%d body=%s", rec.Code, rec.Body.String())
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
		t.Errorf("QualityAll node-nl-1: clients=%d, want 11 (не 22 RAW)", got)
	}
	if got := byID["node-de-1"]; got != 2 {
		t.Errorf("QualityAll node-de-1: clients=%d, want 2 (не 4 RAW)", got)
	}
}
