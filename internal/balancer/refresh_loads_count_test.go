package balancer

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

// countFixtureBalancer — 13 клиентов, 26 записей (дубль any+NL на той же ноде).
// RAW-счёт завышен: node-nl-1=22, node-de-1=4. Актуальный: 11+2.
func countFixtureBalancer(t *testing.T) *store.Store {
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

// TestRefreshLoadsClientsCountNotInflated — refreshLoads считает актуальные
// уникальные клиенты (11 на nl-1), а не RAW (22 — дубль any+NL на той же ноде).
func TestRefreshLoadsClientsCountNotInflated(t *testing.T) {
	s := countFixtureBalancer(t)
	var online []string
	for i := 1; i <= 13; i++ {
		online = append(online, fmt.Sprintf("u%d@count.test", i))
	}
	c := NewController(s, &xray.Client{Stats: batchStats{read: func() ([]string, error) { return online, nil }}})
	c.refreshLoads(context.Background())
	c.mu.Lock()
	defer c.mu.Unlock()
	if got := c.loads["node-nl-1"].Clients; got != 11 {
		t.Errorf("refreshLoads node-nl-1: Clients=%d, want 11 (не 22 RAW)", got)
	}
	if got := c.loads["node-de-1"].Clients; got != 2 {
		t.Errorf("refreshLoads node-de-1: Clients=%d, want 2 (не 4 RAW)", got)
	}
}

// TestRefreshLoadsNoFakeZeroOnError — при ошибке БД refreshLoads НЕ выдумывает
// свободную нагрузку (load=0): предыдущие значения c.loads сохраняются.
func TestRefreshLoadsNoFakeZeroOnError(t *testing.T) {
	s := countFixtureBalancer(t)
	c := NewController(s, &xray.Client{Stats: batchStats{read: func() ([]string, error) { return nil, nil }}})
	// установим заведомо ненулевые нагрузки
	c.mu.Lock()
	c.loads["node-nl-1"] = NodeLoad{NodeID: "node-nl-1", Load: 0.7, Clients: 9}
	c.loads["node-de-1"] = NodeLoad{NodeID: "node-de-1", Load: 0.3, Clients: 1}
	c.mu.Unlock()
	// сломаем чтение: дропнем assignments
	if _, err := s.DB().Exec(`DROP TABLE assignments`); err != nil {
		t.Fatal(err)
	}
	c.refreshLoads(context.Background())
	// предыдущие значения сохранены — не обнулены
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.loads["node-nl-1"].Load == 0 {
		t.Error("refreshLoads обнулил load при ошибке БД (выдумал свободную ноду)")
	}
	if c.loads["node-nl-1"].Clients == 0 {
		t.Error("refreshLoads обнулил Clients при ошибке БД")
	}
}
