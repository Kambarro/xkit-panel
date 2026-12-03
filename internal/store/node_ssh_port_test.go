package store

import "testing"

func TestNodeSSHPortRoundTrip(t *testing.T) {
	s, err := Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.UpsertNode(Node{ID: "custom", Country: "NL", Host: "node.example", SSHPort: 2222, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertNode(Node{ID: "default", Country: "NL", Host: "default.example", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	nodes, err := s.NodesByCountry("NL")
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 {
		t.Fatalf("got %d nodes", len(nodes))
	}
	ports := map[string]int{}
	for _, n := range nodes {
		ports[n.ID] = n.SSHPort
	}
	if ports["custom"] != 2222 || ports["default"] != 22 {
		t.Fatalf("ssh ports = %#v", ports)
	}

	if err := s.UpsertNode(Node{ID: "custom", Country: "NL", Host: "node.example", SSHPort: 2200, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	all, err := s.AllNodes()
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range all {
		if n.ID == "custom" && n.SSHPort != 2200 {
			t.Fatalf("updated ssh port = %d", n.SSHPort)
		}
	}
}
