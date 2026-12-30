package store

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
)

func TestDNSTransportReceipts(t *testing.T) {
	s, e := Open(filepath.Join(t.TempDir(), "db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	n := Node{ID: "a", Name: "First", Host: "first.example", Enabled: true}
	if e = s.UpsertNode(n); e != nil {
		t.Fatal(e)
	}
	p, e := s.ExitDNSPolicy()
	if e != nil {
		t.Fatal(e)
	}
	q := p
	q.Common = []string{"8.8.8.8"}
	if e = s.SaveExitDNSPolicy(p, q); e != nil {
		t.Fatal(e)
	}
	if e = s.ActivateExitDNS("a", q, q, nil); e != nil {
		t.Fatal(e)
	}
	if e = s.UpsertAWGCascade(AWGCascade{NodeID: n.ID, Enabled: true, Port: 51820, MasterPub: "m", NodePub: "n"}); e != nil {
		t.Fatal(e)
	}
	if a, _, err := s.AWGDNSReceipt(n.ID); err != nil || len(a) != 0 {
		t.Fatal("Xray settings leaked into AWG")
	}
	fresh := []string{"9.9.9.9"}
	if e = s.ActivateAWGDNS(n.ID, q, nil, nil, fresh); e != nil {
		t.Fatal(e)
	}
	if e = s.ActivateAWGDNS(n.ID, q, nil, nil, nil); !errors.Is(e, ErrExitDNSConflict) {
		t.Fatal("accepted stale preview", e)
	}
	if a, override, err := s.AWGDNSReceipt(n.ID); err != nil || !slices.Equal(a, fresh) || !slices.Equal(override, fresh) {
		t.Fatal("missing AWG override")
	}
	if old, err := s.EffectiveExitDNS(n.ID); err != nil || !slices.Equal(old, q.Common) {
		t.Fatal("AWG changed Xray")
	}
	if e = s.ActivateAWGDNS(n.ID, q, fresh, fresh, nil); e != nil {
		t.Fatal(e)
	}
	if a, override, err := s.AWGDNSReceipt(n.ID); err != nil || !slices.Equal(a, q.Common) || len(override) != 0 {
		t.Fatal("inheritance")
	}
	n.Host = "another.example"
	if e = s.UpsertNode(n); e != nil {
		t.Fatal(e)
	}
	if a, _, err := s.AWGDNSReceipt(n.ID); err != nil || len(a) != 0 {
		t.Fatal("node replacement inherited policy")
	}
}
