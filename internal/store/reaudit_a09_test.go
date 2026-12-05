package store

import "testing"

// A-09: NodeExists — базовая проверка наличия ноды по ID.
func TestNodeExists(t *testing.T) {
	s := openTestStore(t)
	if ok, err := s.NodeExists(""); err != nil || ok {
		t.Fatalf("пустой ID: ok=%v err=%v", ok, err)
	}
	if ok, err := s.NodeExists("node-de-abc"); err != nil || ok {
		t.Fatalf("несуществующая нода: ok=%v err=%v", ok, err)
	}
	if err := s.UpsertNode(Node{ID: "node-de-abc", Country: "DE", Host: "1.2.3.4", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.NodeExists("node-de-abc"); err != nil || !ok {
		t.Fatalf("существующая нода не найдена: ok=%v err=%v", ok, err)
	}
}

// A-09: UpsertNode с конфликтом ID перезаписывает (прежнее поведение, которое
// генератор теперь обходит через generateUniqueNodeID + NodeExists).
func TestUpsertNodeOverwritesOnCollision(t *testing.T) {
	s := openTestStore(t)
	if err := s.UpsertNode(Node{ID: "node-de-x", Country: "DE", Host: "1.1.1.1", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// коллизия ID, другой host — UpsertNode перезаписывает (баг A-09 в caller)
	if err := s.UpsertNode(Node{ID: "node-de-x", Country: "DE", Host: "2.2.2.2", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	var host string
	s.db.QueryRow(`SELECT host FROM nodes WHERE id=?`, "node-de-x").Scan(&host)
	if host != "2.2.2.2" {
		t.Fatalf("UpsertNode не перезаписал host=%s (ожидалось 2.2.2.2) — подтверждение бага A-09", host)
	}
}
