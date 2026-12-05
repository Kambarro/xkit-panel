package store

import "testing"

// TestMTUSplitDefaults — два независимых дефолта MTU по туннелям
// (клиент→мастер и мастер→нода), наследование и переопределение.
func TestMTUSplitDefaults(t *testing.T) {
	s, err := Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// По умолчанию обе стороны — 1280.
	if got := s.DefaultClientMTU(); got != MTUDefault {
		t.Fatalf("client default = %d, want %d", got, MTUDefault)
	}
	if got := s.DefaultNodeMTU(); got != MTUDefault {
		t.Fatalf("node default = %d, want %d", got, MTUDefault)
	}

	// Раздельные дефолты независимы.
	s.SetDefaultClientMTU(1200)
	s.SetDefaultNodeMTU(1380)
	if got := s.DefaultClientMTU(); got != 1200 {
		t.Fatalf("client default = %d, want 1200", got)
	}
	if got := s.DefaultNodeMTU(); got != 1380 {
		t.Fatalf("node default = %d, want 1380", got)
	}

	// Наследование: у кого своего MTU нет — берёт СВОЙ дефолт (не чужой).
	if got := s.ClientMTU("nobody@x"); got != 1200 {
		t.Fatalf("client inherit = %d, want 1200", got)
	}
	if got := s.NodeMTU("no-such-node"); got != 1380 {
		t.Fatalf("node inherit = %d, want 1380", got)
	}

	// Свой MTU ноды перекрывает дефолт.
	if err := s.UpsertNode(Node{ID: "n1", Country: "NL", Host: "h1.example", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	s.SetNodeMTU("n1", 1250)
	if got := s.NodeMTU("n1"); got != 1250 {
		t.Fatalf("node override = %d, want 1250", got)
	}

	// 0 = сброс к дефолту (1280), не 1000.
	s.SetDefaultClientMTU(0)
	if got := s.DefaultClientMTU(); got != MTUDefault {
		t.Fatalf("client reset = %d, want %d", got, MTUDefault)
	}
}

// TestMTUNilDefaultDoesNotLeak — старый единый ключ не должен протекать:
// DefaultNodeMTU/DefaultClientMTU читают ТОЛЬКО свои ключи.
func TestMTUSplitKeysIndependent(t *testing.T) {
	s, err := Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	s.SetDefaultClientMTU(1100)
	// Меняем нодовый дефолт — клиентский не должен измениться.
	s.SetDefaultNodeMTU(1400)
	if got := s.DefaultClientMTU(); got != 1100 {
		t.Fatalf("client default changed by node set: %d", got)
	}
	if got := s.DefaultNodeMTU(); got != 1400 {
		t.Fatalf("node default = %d", got)
	}
}
