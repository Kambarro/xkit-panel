package pathpolicy

import (
	"testing"
	"time"
)

func TestAWGVerifiedFailback(t *testing.T) {
	var s State
	now := time.Unix(10000, 0)
	s.Changed(now)
	spare, live := 0, 0
	m := Monitor{AWG: true, Check: func(f string) bool {
		if f == "ipv6" {
			live++
			return live > 1
		}
		return true
	}, Spare: func(f string) bool {
		if f != "ipv6" {
			t.Fatal(f)
		}
		spare++
		return true
	}}
	for i := 0; i <= 10; i++ {
		want := "ipv4"
		if i == 10 {
			want = "ipv6"
		}
		if got := s.Select(now.Add(time.Duration(i)*time.Minute), "auto", "ipv4", m); got != want {
			t.Fatal(i, got)
		}
	}
	if spare != 11 || live != 2 {
		t.Fatal(spare, live)
	}
}

func TestWindow(t *testing.T) {
	var h Window
	now := time.Unix(10000, 0)
	for i := 0; i <= 20; i++ {
		h.Record(now, i != 0, 30*time.Millisecond, false)
	}
	if q := h.Summary(now); q.Samples != 20 || q.Success != 100 || q.RTT != 30 {
		t.Fatal(q)
	}
	h.Record(now, false, 0, true)
	q := h.Summary(now)
	// The failed isolated sample must not borrow a production RTT.
	if q.Success != 95 || q.RTT != 0 || !q.Isolated {
		t.Fatal(q)
	}
	if h.Summary(now.Add(time.Hour)).Samples != 0 {
		t.Fatal("expired")
	}
}
func TestOptimal(t *testing.T) {
	a := Quality{Samples: 10, Success: 100, RTT: 35, Mbps: 100}
	b := a
	b.Mbps = 300
	if !Better(b, a) || Better(a, b) {
		t.Fatal("speed")
	}
	b.Success = 60
	if Better(b, a) {
		t.Fatal("unstable")
	}
	b = a
	b.RTT = 5
	if !Better(b, a) {
		t.Fatal("latency")
	}
	b = a
	b.RTT = 34
	if Better(b, a) {
		t.Fatal("flapping")
	}
	b = a
	b.Mbps = 0
	if Better(a, b) {
		t.Fatal("unpaired speed")
	}
}
func TestSpareConfirmation(t *testing.T) {
	var s State
	now := time.Unix(5000, 0)
	s.Changed(now)
	for i := 0; i < 8; i++ {
		at := now.Add(time.Duration(i) * time.Minute)
		if !s.SpareDue(at) {
			t.Fatal(i)
		}
		if got := s.Promote(at, true); got != (i == 7) {
			t.Fatal(i, got)
		}
		if s.SpareDue(at) {
			t.Fatal("twice")
		}
	}
}
