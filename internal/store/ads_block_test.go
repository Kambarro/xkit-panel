package store

import "testing"

// TestAdsBlockRoundTrip — per-client пресет хранится в clients и по умолчанию выключен.
func TestAdsBlockRoundTrip(t *testing.T) {
	s, err := Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.UpsertClient(Client{Email: "client@example.com", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if got := s.AdsBlock("client@example.com"); got != 0 {
		t.Fatalf("default ads block = %d, want 0", got)
	}
	for _, level := range []int{1, 2, 0} {
		if err := s.SetAdsBlock("client@example.com", level); err != nil {
			t.Fatal(err)
		}
		if got := s.AdsBlock("client@example.com"); got != level {
			t.Fatalf("ads block = %d, want %d", got, level)
		}
	}
	for _, level := range []int{-1, 3} {
		if err := s.SetAdsBlock("client@example.com", level); err == nil {
			t.Fatalf("level %d accepted", level)
		}
	}
}
