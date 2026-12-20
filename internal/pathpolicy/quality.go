package pathpolicy

import "time"

// A bounded window per node and IP family. No credentials or raw payloads.
type Sample struct {
	At       int64   `json:"at"`
	OK       bool    `json:"ok"`
	MS       float64 `json:"ms"`
	Isolated bool    `json:"isolated,omitempty"`
}
type Window []Sample
type Quality struct {
	Samples   int     `json:"samples"`
	Success   float64 `json:"success_pct"`
	RTT       float64 `json:"rtt_ms"`
	Mbps      float64 `json:"mbps"`
	Updated   int64   `json:"updated"`
	Isolated  bool    `json:"isolated"`
	SurveyRTT float64 `json:"-"`
}

func (h *Window) Record(now time.Time, ok bool, d time.Duration, isolated bool) {
	*h = append(*h, Sample{now.Unix(), ok, float64(d) / float64(time.Millisecond), isolated})
	if len(*h) > 20 {
		*h = (*h)[len(*h)-20:]
	}
}
func (h Window) Summary(now time.Time) Quality {
	var q Quality
	good, count := 0, 0
	for i := len(h) - 1; i >= 0 && q.Samples < 20; i-- {
		x := h[i]
		if x.At > now.Unix() || x.At < now.Add(-30*time.Minute).Unix() {
			continue
		}
		if q.Samples == 0 {
			q.Updated = x.At
			q.Isolated = x.Isolated
		}
		q.Samples++
		if x.OK {
			good++
			if x.Isolated == q.Isolated && x.MS > 0 {
				q.RTT += x.MS
				count++
			}
		}
	}
	if q.Samples > 0 {
		q.Success = 100 * float64(good) / float64(q.Samples)
	}
	if count > 0 {
		q.RTT /= float64(count)
	}
	return q
}

// Use paired data only. An isolated AWG round trip and a real HTTPS request
// do not have comparable latency. Prefer reliability over a faster flaky link.
func Better(candidate, current Quality) bool {
	if candidate.Samples == 0 || candidate.Success == 0 {
		return false
	}
	if current.Samples == 0 || current.Success == 0 {
		return true
	}
	if candidate.Success+5 < current.Success {
		return false
	}
	if candidate.Success > current.Success+10 {
		return true
	}
	delta := 0.6 * (candidate.Success - current.Success) / 100
	a, b := candidate.RTT, current.RTT
	if candidate.Isolated != current.Isolated {
		a, b = candidate.SurveyRTT, current.SurveyRTT
	}
	if a > 0 && b > 0 {
		delta += 0.2 * (b - a) / max(a, b)
	}
	if candidate.Mbps > 0 && current.Mbps > 0 {
		delta += 0.2 * (candidate.Mbps - current.Mbps) / max(candidate.Mbps, current.Mbps)
	}
	return delta > 0.06
}

// ResetConfirmations discards evidence, not the probe interval or switch cooldown.
func (s *State) ResetConfirmations() { s.consecutive = 0 }

func (s *State) SpareDue(now time.Time) bool { return !now.Before(s.spare) }
func (s *State) Promote(now time.Time, better bool) bool {
	if !s.SpareDue(now) {
		return false
	}
	s.spare = now.Add(time.Minute)
	if !better || now.Before(s.next) {
		s.consecutive = 0
		return false
	}
	s.consecutive++
	if s.consecutive < 3 {
		return false
	}
	s.consecutive = 0
	return true
}
