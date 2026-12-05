// Package clientactivity classifies observed client traffic for display only.
package clientactivity

import (
	"strings"
	"sync"
	"time"

	statscmd "github.com/xtls/xray-core/app/stats/command"
)

const (
	ActiveWindow = 10 * time.Second
	IdleWindow   = 10 * time.Minute
	PollInterval = 3 * time.Second
)

const (
	Active   = "active"
	Recent   = "recent"
	Idle     = "idle"
	Unknown  = "unknown"
	Disabled = "disabled"
)

type Status struct {
	State        string `json:"state"`
	LastActiveAt int64  `json:"last_active_at,omitempty"`
}

type counters struct {
	up, down         int64
	haveUp, haveDown bool
}

type sample struct {
	counters
	seen, since, last time.Time
}

// Tracker has a single background writer and concurrent snapshot readers.
// A restart or blind interval begins a new baseline, never a false burst.
type Tracker struct {
	mu        sync.RWMutex
	users     map[string]sample
	sampledAt time.Time
	valid     bool
}

// Observe accepts a complete Xray counter snapshot from one non-resetting RPC.
func (t *Tracker) Observe(at time.Time, stats []*statscmd.Stat, err error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	previous := t.sampledAt
	continuous := t.valid && at.After(previous) && at.Sub(previous) <= ActiveWindow
	t.sampledAt, t.valid = at, err == nil
	if err != nil {
		return
	}
	read := make(map[string]counters)
	for _, st := range stats {
		name, ok := strings.CutPrefix(st.GetName(), "user>>>")
		email, dir, found := strings.Cut(name, ">>>traffic>>>")
		if !ok || !found || email == "" || st.GetValue() < 0 {
			continue
		}
		c := read[email]
		switch dir {
		case "uplink":
			c.up, c.haveUp = st.GetValue(), true
		case "downlink":
			c.down, c.haveDown = st.GetValue(), true
		default:
			continue
		}
		read[email] = c
	}
	for email, prev := range t.users {
		if _, ok := read[email]; !ok && at.Sub(prev.seen) >= IdleWindow {
			delete(t.users, email)
		}
	}
	if t.users == nil {
		t.users = make(map[string]sample, len(read))
	}
	for email, c := range read {
		old := t.users[email]
		next := sample{counters: c, seen: at, since: at, last: old.last}
		if continuous && old.seen.Equal(previous) {
			up := c.haveUp && old.haveUp
			down := c.haveDown && old.haveDown
			if up && c.up > old.up || down && c.down > old.down {
				next.last = at
			}
			if c.haveUp == old.haveUp && c.haveDown == old.haveDown && (!up || c.up >= old.up) && (!down || c.down >= old.down) {
				next.since = old.since
			}
		}
		t.users[email] = next
	}
}

type Snapshot struct {
	statuses map[string]Status
}

func (t *Tracker) Snapshot(now time.Time) Snapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := Snapshot{statuses: make(map[string]Status, len(t.users))}
	fresh := t.valid && now.Sub(t.sampledAt) <= ActiveWindow
	for email, p := range t.users {
		status := Status{State: Unknown}
		if !p.last.IsZero() {
			status.LastActiveAt = p.last.Unix()
		}
		if fresh && p.seen.Equal(t.sampledAt) {
			switch {
			case !p.last.IsZero() && now.Sub(p.last) < ActiveWindow:
				status.State = Active
			case !p.last.IsZero() && now.Sub(p.last) < IdleWindow:
				status.State = Recent
			case now.Sub(p.since) >= IdleWindow:
				status.State = Idle
			}
		}
		out.statuses[email] = status
	}
	return out
}

func (s Snapshot) ForClient(email string, enabled bool) Status {
	if !enabled {
		return Status{State: Disabled}
	}
	if status, ok := s.statuses[email]; ok {
		return status
	}
	return Status{State: Unknown}
}
