package store

import (
	"fmt"
	"path/filepath"
	"testing"
)

// countFixtureStore — БД с 3 нодами и 13 включёнными клиентами (country=NL).
// По 2 записи assignments на клиента: текущая (NL, ts=2000) + устаревший дубль
// (any, ts=1000) на той же ноде. RAW-счётчики завышены (дубль на ноде):
// node-nl-1=22, node-de-1=4. CurrentClientsByNode должен считать уникальные
// email-ы: 11 на node-nl-1, 2 на node-de-1 (дубль на одной ноде = 1).
// Имена/домены синтетические (.test), БД — tempdir.
func countFixtureStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	for _, n := range []Node{
		{ID: "node-nl-1", Name: "Node-NL", Country: "NL", Health: "alive", Enabled: true, Capacity: 50},
		{ID: "node-de-1", Name: "Node-DE", Country: "DE", Health: "alive", Enabled: true, Capacity: 50},
		{ID: "node-us-1", Name: "Node-US", Country: "US", Health: "alive", Enabled: true, Capacity: 50},
	} {
		if err := s.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 13; i++ {
		email := fmt.Sprintf("u%d@count.test", i)
		if err := s.UpsertClient(Client{
			Email: email, UUID: fmt.Sprintf("uuid-%d", i), SubID: fmt.Sprintf("sub-%d", i),
			Country: "NL", Enabled: true,
		}); err != nil {
			t.Fatal(err)
		}
		nodeID := "node-nl-1"
		if i >= 12 {
			nodeID = "node-de-1"
		}
		// текущая строка (NL) — свежая
		if err := s.SetAssignment(Assignment{
			Email: email, Country: "NL", NodeID: nodeID,
			RuleTag: "c:" + email + ":NL", Status: "sticky",
		}); err != nil {
			t.Fatal(err)
		}
		// устаревший дубль (any) — старше, на той же ноде
		if err := s.SetAssignment(Assignment{
			Email: email, Country: "any", NodeID: nodeID,
			RuleTag: "c:" + email + ":any", Status: "sticky",
		}); err != nil {
			t.Fatal(err)
		}
	}
	// updated_at: текущие (NL)=2000, устаревшие (any)=1000
	s.DB().Exec(`UPDATE assignments SET updated_at=1000 WHERE country='any'`)
	s.DB().Exec(`UPDATE assignments SET updated_at=2000 WHERE country='NL'`)
	return s
}

// TestCurrentClientsByNodeThirteenClients — 13 клиентов, 26 записей (по 2 на
// клиента: NL + any на той же ноде). RAW-счёт AssignmentsByAllNodes завышен
// (дубль на ноде: 22+4=26), CurrentClientsByNode даёт актуальные уникальные:
// 11+2=13. История не удаляется (26 строк в БД).
func TestCurrentClientsByNodeThirteenClients(t *testing.T) {
	s := countFixtureStore(t)

	// RAW: дубль на ноде → 22 на nl-1, 4 на de-1 (завышено)
	raw, err := s.AssignmentsByAllNodes()
	if err != nil {
		t.Fatal(err)
	}
	if got := len(raw["node-nl-1"]); got != 22 {
		t.Fatalf("RAW node-nl-1: %d строк, want 22 (дубль)", got)
	}
	if got := len(raw["node-de-1"]); got != 4 {
		t.Fatalf("RAW node-de-1: %d строк, want 4 (дубль)", got)
	}

	// CurrentClientsByNode: уникальные email-ы → 11+2=13
	cur, err := s.CurrentClientsByNode()
	if err != nil {
		t.Fatalf("CurrentClientsByNode: %v", err)
	}
	if got := cur["node-nl-1"]; got != 11 {
		t.Fatalf("node-nl-1: %d клиентов, want 11 (дубль=1)", got)
	}
	if got := cur["node-de-1"]; got != 2 {
		t.Fatalf("node-de-1: %d клиентов, want 2 (дубль=1)", got)
	}
	if got := cur["node-us-1"]; got != 0 {
		t.Fatalf("node-us-1: %d клиентов, want 0 (нет назначений)", got)
	}
	// история не удалена
	all, _ := s.AllAssignments()
	if len(all) != 26 {
		t.Fatalf("БД почищена: %d строк, want 26", len(all))
	}
}

// TestCurrentClientsByNodeVariant — действительный доп.маршрут того же
// пользователя на другой ноде (второе устройство, свежее базы): считается
// на другой ноде. Сумма по нодам может превышать число клиентов.
func TestCurrentClientsByNodeVariant(t *testing.T) {
	s := countFixtureStore(t)
	// u1 → доп.вариант DE на node-de-1, свежее базы (ts=3000)
	s.SetAssignment(Assignment{
		Email: "u1@count.test", Country: "DE", NodeID: "node-de-1",
		RuleTag: "c:u1@count.test:DE", Status: "sticky",
	})
	s.DB().Exec(`UPDATE assignments SET updated_at=3000 WHERE email='u1@count.test' AND country='DE'`)

	cur, err := s.CurrentClientsByNode()
	if err != nil {
		t.Fatalf("CurrentClientsByNode: %v", err)
	}
	// u1 base осталась на nl-1 → 11; вариант u1 на de-1 → 2+1=3
	if got := cur["node-nl-1"]; got != 11 {
		t.Fatalf("node-nl-1: %d, want 11", got)
	}
	if got := cur["node-de-1"]; got != 3 {
		t.Fatalf("node-de-1: %d, want 3 (2 базы + 1 вариант u1)", got)
	}
}

// TestCurrentClientsByNodeDisabled — disabled-клиент не считается нагрузкой.
func TestCurrentClientsByNodeDisabled(t *testing.T) {
	s := countFixtureStore(t)
	// u14@count.test — disabled, с назначением на node-nl-1
	s.UpsertClient(Client{
		Email: "u14@count.test", UUID: "uuid-14", SubID: "sub-14",
		Country: "NL", Enabled: false,
	})
	s.SetAssignment(Assignment{
		Email: "u14@count.test", Country: "NL", NodeID: "node-nl-1",
		RuleTag: "c:u14@count.test:NL", Status: "sticky",
	})
	s.SetAssignment(Assignment{
		Email: "u14@count.test", Country: "any", NodeID: "node-nl-1",
		RuleTag: "c:u14@count.test:any", Status: "sticky",
	})
	s.DB().Exec(`UPDATE assignments SET updated_at=1000 WHERE email='u14@count.test' AND country='any'`)
	s.DB().Exec(`UPDATE assignments SET updated_at=2000 WHERE email='u14@count.test' AND country='NL'`)

	cur, err := s.CurrentClientsByNode()
	if err != nil {
		t.Fatalf("CurrentClientsByNode: %v", err)
	}
	// u14 disabled → не считается → nl-1 осталось 11
	if got := cur["node-nl-1"]; got != 11 {
		t.Fatalf("node-nl-1: %d, want 11 (disabled не считается)", got)
	}
}

// TestCurrentClientsByNodeOrphan — строки-сироты (клиент удалён) не считаются.
func TestCurrentClientsByNodeOrphan(t *testing.T) {
	s := countFixtureStore(t)
	// Legacy orphan data can only be seeded with foreign keys disabled.
	if _, err := s.DB().Exec(`PRAGMA foreign_keys=OFF`); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAssignment(Assignment{
		Email: "ghost@count.test", Country: "NL", NodeID: "node-nl-1",
		RuleTag: "c:ghost:NL", Status: "sticky",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`PRAGMA foreign_keys=ON`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`UPDATE assignments SET updated_at=2000 WHERE email='ghost@count.test'`); err != nil {
		t.Fatal(err)
	}
	all, err := s.AllAssignments()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, a := range all {
		if a.Email == "ghost@count.test" {
			found = true
		}
	}
	if !found {
		t.Fatal("orphan fixture was not inserted; test would pass without exercising an orphan")
	}

	cur, err := s.CurrentClientsByNode()
	if err != nil {
		t.Fatalf("CurrentClientsByNode: %v", err)
	}
	// ghost — сирота → не считается → nl-1 осталось 11
	if got := cur["node-nl-1"]; got != 11 {
		t.Fatalf("node-nl-1: %d, want 11 (сирота не считается)", got)
	}
}

// TestCurrentClientsByNodeError — ошибка БД → error, не пустой успех.
func TestCurrentClientsByNodeError(t *testing.T) {
	s := countFixtureStore(t)
	if _, err := s.DB().Exec(`DROP TABLE assignments`); err != nil {
		t.Fatal(err)
	}
	cur, err := s.CurrentClientsByNode()
	if err == nil {
		t.Fatalf("ожидали ошибку, получили %v", cur)
	}
}
