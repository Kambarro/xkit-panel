// Package pathpolicy selects a verified path, never a new node or protocol.
package pathpolicy

import "time"

// State is private to one master/node pair. Callers serialize all changes.
type State struct {
	spare       time.Time
	next        time.Time
	consecutive int
}

func (s *State) Changed(now time.Time) {
	*s = State{next: now.Add(5 * time.Minute)}
}

// Choose returns an empty family when nothing was confirmed. A failed active
// path is retried before handing a failure to the inter-node balancer.
func (s *State) Choose(now time.Time, mode, active string, awg bool, check func(string) bool) string {
	return s.Select(now, mode, active, Monitor{Check: check, AWG: awg})
}

type Monitor struct {
	Check func(string) bool
	// Promote is the production check after a confirmed spare streak only.
	// Emergency failover always uses Check, even in optimal mode.
	Promote func(string) bool
	Spare   func(string) bool
	Prefer  func(candidate, current string) bool
	AWG     bool
}

// Select never changes a healthy AWG endpoint to measure the spare. The caller
// must still validate the selected production port after an isolated check.
func (s *State) Select(now time.Time, mode, active string, m Monitor) string {
	check := m.Check
	other := "ipv4"
	if active == "ipv4" {
		other = "ipv6"
	}
	measure := m.Spare
	if measure == nil && !m.AWG {
		measure = check
	}
	switch mode {
	case "ipv4", "ipv6":
		if check(mode) {
			if m.Spare != nil && s.SpareDue(now) {
				if mode == "ipv4" {
					other = "ipv6"
				} else {
					other = "ipv4"
				}
				m.Spare(other)
				s.Promote(now, false)
			}
			return mode
		}
		return ""
	case "auto", "optimal":
	default:
		return ""
	}
	if active != "ipv4" && active != "ipv6" {
		if mode == "optimal" && measure != nil && m.Prefer != nil {
			ok4, ok6 := measure("ipv4"), measure("ipv6")
			first, second := "ipv4", "ipv6"
			if ok6 && (!ok4 || m.Prefer("ipv6", "ipv4")) {
				first, second = second, first
			}
			if !m.AWG {
				if ok4 || ok6 {
					return first
				}
				return ""
			}
			if check(first) {
				return first
			}
			if check(second) {
				return second
			}
			return ""
		}
		if check("ipv6") {
			return "ipv6"
		}
		if check("ipv4") {
			return "ipv4"
		}
		return ""
	}
	if !check(active) && !check(active) {
		s.consecutive = 0

		if check(other) {
			return other
		}
		return ""
	}
	if measure != nil && s.SpareDue(now) && (m.Spare != nil || active == "ipv4" && !now.Before(s.next)) {
		ok := measure(other)
		prefer := other == "ipv6"
		if mode == "optimal" {
			prefer = m.Prefer != nil && m.Prefer(other, active)
		}
		if s.Promote(now, ok && prefer) {
			promote := m.Promote
			if promote == nil {
				promote = check
			}
			if !m.AWG || promote(other) {
				return other
			}
		}
	}
	return active
}
