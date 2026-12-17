package api

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDoctorTimer(t *testing.T) {
	s := new(Server)
	ticks := make(chan struct{}, 3)
	cancel := s.scheduleDoctor(context.Background(), time.Millisecond, 10*time.Millisecond, func() []DoctorCheck {
		select {
		case ticks <- struct{}{}:
		default:
		}
		return []DoctorCheck{{ID: "tick"}}
	})
	defer cancel()
	for range 2 {
		select {
		case <-ticks:
		case <-time.After(time.Second):
			t.Fatal("timer stopped")
		}
	}
	cancel()
	if s.doctorLast.Load() == nil {
		t.Fatal("no snapshot")
	}
}

func TestDoctorReportBusy(t *testing.T) {
	s := new(Server)
	s.doctorBusy.Store(true)
	w := httptest.NewRecorder()
	s.doctorReport(w, httptest.NewRequest("GET", "/api/doctor/report", nil))
	if w.Code != 409 {
		t.Fatal(w.Code)
	}
}

func TestAutoDoctorSnapshot(t *testing.T) {
	s := new(Server)
	if s.doctorLast.Load() != nil {
		t.Fatal("premature report")
	}
	calls := 0
	s.checkOnce(func() []DoctorCheck {
		calls++
		if s.checkOnce(func() []DoctorCheck { calls++; return nil }) != nil {
			t.Fatal("overlapping run")
		}
		return []DoctorCheck{{ID: "test"}}
	})
	r := s.doctorLast.Load()
	if calls != 1 || r == nil || r.TS <= 0 || len(r.Checks) != 1 || r.Checks[0].ID != "test" {
		t.Fatal(r)
	}
}
