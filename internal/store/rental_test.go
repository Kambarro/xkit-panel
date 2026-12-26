package store

import (
	"errors"
	"testing"
	"time"
)

func TestRentalUTC(t *testing.T) {
	now := time.Date(2028, 2, 29, 1, 15, 11, 0, time.FixedZone("east", 2*3600)) // 28 февраля, 23:15 UTC
	future := now.AddDate(0, 0, 7).Unix()
	for _, tc := range []struct {
		current int64
		value   string
		expiry  int64
		days    int
	}{
		{future, "30", now.AddDate(0, 0, 30).Unix(), 30},
		{future, "+30", now.AddDate(0, 0, 37).Unix(), 37},
		{0, "+1", now.AddDate(0, 0, 1).Unix(), 1},
		{1, "+3650", now.AddDate(0, 0, 3650).Unix(), 3650},
		{0, "2028-02-29", time.Date(2028, 2, 29, 23, 59, 59, 0, time.UTC).Unix(), 1},
		{future, "2028-02-27", time.Date(2028, 2, 27, 23, 59, 59, 0, time.UTC).Unix(), -1},
		{future, "forever", 0, 0},
	} {
		got, err := RentalExpiry(now, tc.current, tc.value)
		if err != nil || got != tc.expiry || RentalDays(now, got) != tc.days {
			t.Errorf("%q: expiry=%d days=%d err=%v, want %d/%d", tc.value, got, RentalDays(now, got), err, tc.expiry, tc.days)
		}
	}
	for _, value := range []string{"", "0", "+0", "-1", "+", "++1", "1.5", "3651", "+3651", "bad", "2027-02-29", "2028-2-29", "1969-12-31"} {
		if _, err := RentalExpiry(now, future, value); err == nil {
			t.Errorf("accepted %q", value)
		}
	}
}

func TestRentalCAS(t *testing.T) {
	s := openTestStore(t)
	if err := s.UpsertNode(Node{ID: "n", Name: "node", Host: "node.example", Note: "keep", TunnelCfg: "local-config", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRental("master", "", 123, 456); !errors.Is(err, ErrRentalChanged) || s.GetSetting("master_expiry", "missing") != "missing" {
		t.Fatalf("stale insert: %v", err)
	}
	for _, tc := range []struct{ target, id string }{{"master", ""}, {"node", "n"}} {
		save := func(from, to int64) error { return s.SaveRental(tc.target, tc.id, from, to) }
		for _, expected := range []int64{0, 100} {
			start := make(chan struct{})
			results := make(chan error, 2)
			for range 2 {
				go func() { <-start; results <- save(expected, expected+100) }()
			}
			close(start)
			a, b := <-results, <-results
			if a != nil {
				a, b = b, a
			}
			if a != nil || !errors.Is(b, ErrRentalChanged) {
				t.Fatalf("%s: %v / %v", tc.target, a, b)
			}
		}
		if err := save(100, 300); !errors.Is(err, ErrRentalChanged) {
			t.Fatalf("%s replay: %v", tc.target, err)
		}
	}
	var expiry int64
	var cfg, note string
	var enabled bool
	err := s.DB().QueryRow(`SELECT expiry,tunnel_cfg,note,enabled FROM nodes WHERE id='n'`).Scan(&expiry, &cfg, &note, &enabled)
	if err != nil || expiry != 200 || cfg != "local-config" || note != "keep" || !enabled || s.MasterExpiry() != 200 {
		t.Fatalf("unrelated fields changed or wrong expiry: %v", err)
	}
	if err := s.SaveRental("master", "", 200, 0); err != nil || s.GetSetting("master_expiry", "") != "0" {
		t.Fatalf("forever: %v", err)
	}
}

func TestRentalWriteFailure(t *testing.T) {
	s := openTestStore(t)
	for _, tc := range []struct{ target, id string }{{"master", "n"}, {"node", ""}, {"node", "missing"}, {"other", ""}} {
		if err := s.SaveRental(tc.target, tc.id, 0, 123); err == nil {
			t.Errorf("saved %q %q", tc.target, tc.id)
		}
	}
	if _, err := s.DB().Exec(`PRAGMA query_only=ON`); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRental("master", "", 0, 123); err == nil || errors.Is(err, ErrRentalChanged) {
		t.Fatalf("failed write: %v", err)
	}
}
