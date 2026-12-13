package store

import "testing"

// Единая точка чтения нод/клиентов (nodes_query.go) должна отдавать те же
// поля, что раньше отдавали четыре скопированных SELECT — иначе UI/балансер
// тихо теряют данные при изменении схемы.
func TestAllNodesFullParity(t *testing.T) {
	s := currentTestStore(t)
	nodes, err := s.AllNodesFull()
	if err != nil {
		t.Fatalf("AllNodesFull: %v", err)
	}
	if len(nodes) != 3 {
		t.Fatalf("ожидалось 3 ноды, получили %d", len(nodes))
	}
	// порядок: ORDER BY country,priority → DE, NL, US
	if nodes[0].Country != "DE" || nodes[1].Country != "NL" || nodes[2].Country != "US" {
		t.Fatalf("порядок нод неверный: %s,%s,%s", nodes[0].Country, nodes[1].Country, nodes[2].Country)
	}
	if !nodes[1].Enabled || nodes[1].Health != "alive" || nodes[1].Name != "Example-A" {
		t.Fatalf("поля ноды потерялись: %+v", nodes[1])
	}
}

// MTU нод — одним запросом (N+1 в дашборде убран).
func TestNodeMTUsBatch(t *testing.T) {
	s := currentTestStore(t)
	s.SetNodeMTU("node-nl-1", 1340)
	mtus, err := s.NodeMTUs()
	if err != nil {
		t.Fatalf("NodeMTUs: %v", err)
	}
	if mtus["node-nl-1"] != 1340 {
		t.Fatalf("MTU node-nl-1 = %d, ожидалось 1340", mtus["node-nl-1"])
	}
	if _, ok := mtus["node-us-539"]; !ok {
		t.Fatal("в карте должны быть все ноды, включая без MTU")
	}
}

// Назначения, сгруппированные по ноде, должны совпадать с построчным чтением.
func TestAssignmentsByAllNodes(t *testing.T) {
	s := currentTestStore(t)
	grouped, err := s.AssignmentsByAllNodes()
	if err != nil {
		t.Fatalf("AssignmentsByAllNodes: %v", err)
	}
	if got := len(grouped["node-us-539"]); got != 3 {
		t.Fatalf("node-us-539: %d назначений, ожидалось 3", got)
	}
	if got := len(grouped["node-nl-1"]); got != 1 {
		t.Fatalf("node-nl-1: %d назначений, ожидалось 1", got)
	}
}

// Клиенты читаются одним запросом, поля (включая MTU/Enabled) на месте.
func TestAllClients(t *testing.T) {
	s := currentTestStore(t)
	clients, err := s.AllClients()
	if err != nil {
		t.Fatalf("AllClients: %v", err)
	}
	if len(clients) != 1 || clients[0].Email != "client" || !clients[0].Enabled {
		t.Fatalf("клиенты прочитаны неверно: %+v", clients)
	}
}
