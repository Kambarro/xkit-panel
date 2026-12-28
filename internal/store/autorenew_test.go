package store

import (
	"testing"
	"time"
)

func TestNextRenewTime(t *testing.T) {
	// daily: +1 день
	base := time.Date(2026, 1, 15, 10, 0, 0, 0, time.UTC).Unix()
	if got := NextRenewTime("daily", 0, base); got != time.Date(2026, 1, 16, 10, 0, 0, 0, time.UTC).Unix() {
		t.Errorf("daily: %d", got)
	}
	// weekly: +7 дней
	if got := NextRenewTime("weekly", 0, base); got != time.Date(2026, 1, 22, 10, 0, 0, 0, time.UTC).Unix() {
		t.Errorf("weekly: %d", got)
	}
	// days: +N
	if got := NextRenewTime("days", 10, base); got != time.Date(2026, 1, 25, 10, 0, 0, 0, time.UTC).Unix() {
		t.Errorf("days: %d", got)
	}
	// none: 0
	if got := NextRenewTime("none", 0, base); got != 0 {
		t.Errorf("none should be 0: %d", got)
	}
}

func TestMonthlyClamp(t *testing.T) {
	// УРОК 3x-ui: 31 jan + 1 month должно clamp к 28 feb (не 3 mar!)
	jan31 := time.Date(2026, 1, 31, 12, 0, 0, 0, time.UTC).Unix()
	got := NextRenewTime("monthly", 0, jan31)
	want := time.Date(2026, 2, 28, 12, 0, 0, 0, time.UTC).Unix() // 2026 не високосный
	if got != want {
		t.Errorf("monthly clamp jan31→feb28: got %s want %s", time.Unix(got, 0).Format("2006-01-02"), time.Unix(want, 0).Format("2006-01-02"))
	}
	// 31 mar + 1 month → 30 apr (clamp)
	mar31 := time.Date(2026, 3, 31, 12, 0, 0, 0, time.UTC).Unix()
	got = NextRenewTime("monthly", 0, mar31)
	want = time.Date(2026, 4, 30, 12, 0, 0, 0, time.UTC).Unix()
	if got != want {
		t.Errorf("monthly clamp mar31→apr30: got %s want %s", time.Unix(got, 0).Format("2006-01-02"), time.Unix(want, 0).Format("2006-01-02"))
	}
	// 15 jan + 1 month → 15 feb (без clamp)
	jan15 := time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC).Unix()
	got = NextRenewTime("monthly", 0, jan15)
	want = time.Date(2026, 2, 15, 12, 0, 0, 0, time.UTC).Unix()
	if got != want {
		t.Errorf("monthly jan15→feb15: got %s", time.Unix(got, 0).Format("2006-01-02"))
	}
	// високосный год: 31 jan 2028 → 29 feb 2028
	jan31leap := time.Date(2028, 1, 31, 12, 0, 0, 0, time.UTC).Unix()
	got = NextRenewTime("monthly", 0, jan31leap)
	want = time.Date(2028, 2, 29, 12, 0, 0, 0, time.UTC).Unix()
	if got != want {
		t.Errorf("leap year jan31→feb29: got %s", time.Unix(got, 0).Format("2006-01-02"))
	}
}

func TestRenewalBoundaries(t *testing.T) {
	s := trafficTestStore(t)
	const email = "test@example.org"
	jan := time.Date(2028, 1, 31, 12, 0, 0, 0, time.Local).Unix()
	if err := s.UpsertClient(Client{Email: email, UUID: "u", SubID: "s", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"monthly", "daily", "weekly", "days"} {
		t.Run(mode, func(t *testing.T) {
			if _, err := s.DB().Exec(`UPDATE clients SET autorenew_mode=?,autorenew_days=9,expiry=?,last_renew_at=0`, mode, jan); err != nil {
				t.Fatal(err)
			}
			boundary := jan
			for _, lag := range []int64{90, 1, 0} {
				if due, err := s.ClientsDueForRenewal(boundary - 1); err != nil || len(due) != 0 {
					t.Fatalf("early: %v %v", due, err)
				}
				now := boundary + lag
				due, err := s.ClientsDueForRenewal(now)
				if err != nil || len(due) != 1 {
					t.Fatalf("not due at %d + %d: %v %v", boundary, lag, due, err)
				}
				got, err := s.ApplyDueRenewal(due[0], now, nil)
				boundary = NextRenewTime(mode, 9, boundary)
				if err != nil || got != boundary || s.GetAutoRenew(email).LastRenewAt != now {
					t.Fatalf("got %d, want %d, err=%v", got, boundary, err)
				}
			}
		})
	}
}

func TestRenewalPeriodicResetPreservesTerm(t *testing.T) {
	s := trafficTestStore(t)
	const email = "test@example.org"
	now := time.Date(2028, 1, 31, 12, 0, 0, 0, time.Local).Unix()
	if err := s.UpsertClient(Client{Email: email, UUID: "u", SubID: "s", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name         string
		expiry, last int64
		reset, due   bool
	}{
		{"paid", now + 60*86400, now - 2*86400, true, true},
		{"unlimited-reset", 0, now - 2*86400, true, true},
		{"unlimited-no-reset", 0, now - 2*86400, false, false},
		{"unlimited-no-anchor", 0, 0, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.DB().Exec(`UPDATE clients SET autorenew_mode='daily',expiry=?,last_renew_at=?,autorenew_reset_traffic=?,used_bytes=42`, tc.expiry, tc.last, tc.reset); err != nil {
				t.Fatal(err)
			}
			due, err := s.ClientsDueForRenewal(now)
			if err != nil || (len(due) == 1) != tc.due {
				t.Fatalf("due=%v err=%v", due, err)
			}
			if !tc.due {
				return
			}
			got, err := s.ApplyDueRenewal(due[0], now, nil)
			if err != nil || got != tc.expiry {
				t.Fatalf("changed term: got %d want %d, err=%v", got, tc.expiry, err)
			}
			cl, err := s.GetClient(email)
			if err != nil || cl == nil || cl.Expiry != tc.expiry || cl.UsedBytes != 0 || !cl.Enabled || s.GetAutoRenew(email).LastRenewAt != now {
				t.Fatalf("reset: %+v err=%v", cl, err)
			}
			if due, err := s.ClientsDueForRenewal(now); err != nil || len(due) != 0 {
				t.Fatalf("duplicate: %v %v", due, err)
			}
		})
	}
}

func TestRenewalLateMonthlyResetStartsNewPeriod(t *testing.T) {
	s := trafficTestStore(t)
	const email = "test@example.org"
	at := func(month time.Month, day int) int64 {
		return time.Date(2026, month, day, 12, 0, 0, 0, time.Local).Unix()
	}
	paid, now := at(4, 10), at(2, 28)
	if err := s.UpsertClient(Client{Email: email, UUID: "u", SubID: "s", Enabled: true, Expiry: paid}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`UPDATE clients SET autorenew_mode='monthly',autorenew_reset_traffic=1,last_renew_at=?,used_bytes=42`, at(1, 1)); err != nil {
		t.Fatal(err)
	}
	due, err := s.ClientsDueForRenewal(now)
	if err != nil || len(due) != 1 {
		t.Fatalf("due=%v err=%v", due, err)
	}
	expiry, scheduled, err := s.ApplyDueRenewalWithReceipt(due[0], now, nil)
	if err != nil || expiry != paid || scheduled != at(2, 1) {
		t.Fatalf("expiry=%d scheduled=%v err=%v", expiry, time.Unix(scheduled, 0), err)
	}
	cl, err := s.GetClient(email)
	if err != nil || cl == nil || cl.UsedBytes != 0 || cl.Expiry != paid {
		t.Fatalf("after reset: %+v err=%v", cl, err)
	}
	a, err := s.GetAutoRenewSchedule(email)
	if err != nil || a.LastRenewAt != now || a.Next != at(3, 28) || a.NextAction != "reset" {
		t.Fatalf("last=%v next=%v action=%q err=%v", time.Unix(a.LastRenewAt, 0), time.Unix(a.Next, 0), a.NextAction, err)
	}
	if due, err := s.ClientsDueForRenewal(at(3, 1)); err != nil || len(due) != 0 {
		t.Fatalf("early reset: %v err=%v", due, err)
	}
}

func TestRenewalIndependentMonthlyCycles(t *testing.T) {
	s := trafficTestStore(t)
	const email = "test@example.org"
	at := func(month time.Month, day int) int64 {
		return time.Date(2028, month, day, 12, 0, 0, 0, time.Local).Unix()
	}
	if err := s.UpsertClient(Client{Email: email, UUID: "u", SubID: "s", Enabled: true, Expiry: at(1, 10)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`UPDATE clients SET autorenew_mode='monthly',autorenew_reset_traffic=1,last_renew_at=?,used_bytes=42`, at(1, 1)); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		boundary, now, expiry, last, used int64
		reset                             bool
	}{
		{at(1, 10), at(1, 10), at(2, 10), at(1, 1), 42, false},
		{at(2, 1), at(2, 1) + 90, at(2, 10), at(2, 1) + 90, 0, true},
		{at(2, 10), at(2, 11), at(3, 10), at(2, 1) + 90, 42, false},
		{at(3, 1) + 90, at(5, 12), at(6, 10), at(5, 12), 0, true},
		{at(6, 10), at(6, 10), at(7, 10), at(5, 12), 42, false},
		{at(6, 12), at(6, 12), at(7, 10), at(6, 12), 0, true},
	} {
		if due, err := s.ClientsDueForRenewal(tc.boundary - 1); err != nil || len(due) != 0 {
			t.Fatalf("early: %v %v", due, err)
		}
		due, err := s.ClientsDueForRenewal(tc.now)
		if err != nil || len(due) != 1 {
			t.Fatalf("not due at %d: %v %v", tc.now, due, err)
		}
		samples := 0
		expiry, err := s.ApplyDueRenewal(due[0], tc.now, func(string) (int64, int64, bool) {
			samples++
			return 0, 0, true
		})
		if err != nil || expiry != tc.expiry {
			t.Fatalf("expiry=%d want %d err=%v", expiry, tc.expiry, err)
		}
		cl, err := s.GetClient(email)
		last := s.GetAutoRenew(email).LastRenewAt
		if err != nil || cl == nil || cl.Expiry != tc.expiry || cl.UsedBytes != tc.used || last != tc.last || (samples == 1) != tc.reset || samples > 1 {
			t.Fatalf("at %v: client=%+v last=%v samples=%d err=%v", time.Unix(tc.now, 0), cl, time.Unix(last, 0), samples, err)
		}
		if _, err := s.DB().Exec(`UPDATE clients SET used_bytes=42`); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRenewalCatchUpBeyondOldCutoff(t *testing.T) {
	s := trafficTestStore(t)
	start := time.Date(2020, 3, 10, 12, 0, 0, 0, time.Local)
	now := start.AddDate(0, 0, 1500).Unix() + 1
	if err := s.UpsertClient(Client{Email: "a", UUID: "u", SubID: "s", Enabled: true, Expiry: start.Unix()}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAutoRenew("a", "daily", 1, false); err != nil {
		t.Fatal(err)
	}
	got, err := s.ApplyRenewal("a", now)
	if want := start.AddDate(0, 0, 1501).Unix(); err != nil || got != want {
		t.Fatalf("got %d want %d after cutoff %d, err=%v", got, want, now, err)
	}
}
