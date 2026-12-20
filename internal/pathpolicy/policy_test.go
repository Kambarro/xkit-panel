package pathpolicy

import (
	"strings"
	"testing"
	"time"
)

func TestPathPolicy(t *testing.T) {
	now := time.Unix(5000, 0)
	for _, tc := range []struct {
		name, mode, active, fail, want, attempts string
		awg                                      bool
	}{
		{"legacy untouched", "legacy", "", "", "", "", false},
		{"prefer v6", "auto", "", "", "ipv6", "ipv6", false},
		{"manual no fallback", "ipv6", "", "ipv6", "", "ipv6", false},
		{"initial fallback", "auto", "", "ipv6", "ipv4", "ipv6 ipv4", false},
		{"repeat before failover", "auto", "ipv6", "ipv6", "ipv4", "ipv6 ipv6 ipv4", false},
		{"both failed", "auto", "ipv6", "ipv6 ipv4", "", "ipv6 ipv6 ipv4", false},
		{"AWG does not disrupt a healthy peer", "auto", "ipv4", "", "ipv4", "ipv4", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			var p State
			got := p.Choose(now, tc.mode, tc.active, tc.awg, func(f string) bool { calls = append(calls, f); return !strings.Contains(tc.fail, f) })
			if got != tc.want || strings.Join(calls, " ") != tc.attempts {
				t.Fatal(got, calls)
			}
		})
	}
}
func TestRecoveryCooldown(t *testing.T) {
	now := time.Unix(5000, 0)
	var p State
	p.Changed(now)
	var checks int
	check := func(f string) bool {
		if f == "ipv6" {
			checks++
		}
		return true
	}
	for i := 0; i < 5; i++ {
		if p.Choose(now.Add(time.Duration(i)*time.Minute), "auto", "ipv4", false, check) != "ipv4" {
			t.Fatal("flap")
		}
	}
	if checks != 0 {
		t.Fatal("early return probe")
	}
	for i := 5; i < 8; i++ {
		want := "ipv4"
		if i == 7 {
			want = "ipv6"
		}
		if got := p.Choose(now.Add(time.Duration(i)*time.Minute), "auto", "ipv4", false, check); got != want {
			t.Fatal(i, got)
		}
	}
}
