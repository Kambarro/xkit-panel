package nodesapi

import (
	"context"
	"errors"
	"os/exec"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// SSHState describes management only. Never feed these observations to routing.
type SSHState struct {
	Status    string `json:"ssh_status"`
	CheckedAt int64  `json:"ssh_checked_at,omitempty"`
}

type sshEndpoint struct {
	id, host string
	port     int
}
type sshSample struct {
	endpoint sshEndpoint
	started  time.Time
	state    SSHState
}

// SSHHistory belongs to one Server, not a short-lived API adapter. The dashboard
// only reads it; a restart, stale sample or a new SSH endpoint means unknown.
type SSHHistory struct {
	mu    sync.Mutex
	last  map[string]sshSample
	prune time.Time
}

func (h *SSHHistory) For(n store.Node) SSHState {
	unknown := SSHState{Status: "unknown"}
	if h == nil || n.Health == "provisioning" {
		return unknown
	}
	h.mu.Lock()
	sample, ok := h.last[n.ID]
	h.mu.Unlock()
	if !ok || sample.endpoint.host != n.Host || sample.endpoint.port != n.SSHPort {
		return unknown
	}
	state := sample.state
	age := time.Since(time.Unix(state.CheckedAt, 0))
	if age < 0 || age >= time.Hour {
		state.Status = "unknown"
	}
	return state
}

// Local errors and cancellation do not prove loss of SSH. A failed remote
// command (for example curl to a stopped agent) still required an SSH login.
func sshOutcome(ctx context.Context, err error) string {
	if ctx.Err() != nil {
		return "unknown"
	}
	if err == nil {
		return "available"
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() < 0 {
		return "unknown"
	}
	if exit.ExitCode() == 255 {
		return "unavailable"
	}
	return "available"
}

func (h *SSHHistory) record(endpoint sshEndpoint, started time.Time, status string) SSHState {
	if status == "unknown" || endpoint.id == "" {
		return SSHState{Status: "unknown"}
	}
	now := time.Now()
	state := SSHState{Status: status, CheckedAt: now.Unix()}
	if h == nil {
		return state
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.last == nil {
		h.last = make(map[string]sshSample)
	}
	if !now.Before(h.prune) {
		for id, old := range h.last {
			if now.Sub(old.started) >= 2*time.Hour {
				delete(h.last, id)
			}
		}
		h.prune = now.Add(time.Hour)
	}
	// A late check reports its own result without replacing newer history.
	if old, ok := h.last[endpoint.id]; ok && started.Before(old.started) {
		return state
	}
	h.last[endpoint.id] = sshSample{endpoint, started, state}
	return state
}
