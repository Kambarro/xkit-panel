package balancer

import (
	"crypto/sha256"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Transient evidence never outlives the controller. A new enabled period
// owns a new run, so a response from before a toggle cannot advance it.
type recoveryRun struct {
	lease           *store.AssignmentLease
	host, transport string
	port            int
	config, route   [32]byte
	expires         time.Time
	stickyUntil     time.Time // never extended by a skip or partial recovery
	ProbeStatus
}

type ProbeStatus struct {
	LeaseUntil time.Time `json:"-"` // upper bound when contention hides the path slot
	Recovery   int       `json:"probe_recovery"`
	Skip       string    `json:"probe_skip,omitempty"`
	SkippedAt  int64     `json:"probe_skipped_at,omitempty"`
}

func (b *Balancer) probeRun(id string) *recoveryRun {
	b.recoveryMu.Lock()
	defer b.recoveryMu.Unlock()
	if b.recovery == nil {
		b.recovery = make(map[string]*recoveryRun)
	}
	if b.recovery[id] == nil {
		b.recovery[id] = new(recoveryRun)
	}
	return b.recovery[id]
}

func (c *Controller) InvalidateProbe(id string) {
	if c == nil || c.bal == nil {
		return
	}
	b := c.bal
	b.recoveryMu.Lock()
	defer b.recoveryMu.Unlock()
	if r := b.recovery[id]; r != nil {
		r.lease.Revoke()
	}
	delete(b.recovery, id)
}

func (b *Balancer) pruneRuns(nodes []store.Node) {
	enabled := make(map[string]bool, len(nodes))
	for _, n := range nodes {
		enabled[n.ID] = n.Enabled && n.Health != "provisioning" && !n.Billing.Limited()
	}
	b.recoveryMu.Lock()
	defer b.recoveryMu.Unlock()
	for id := range b.recovery {
		if !enabled[id] {
			b.recovery[id].lease.Revoke()
			delete(b.recovery, id)
		}
	}
}

func (r *recoveryRun) same(n store.Node) bool {
	return r.host == n.Host && r.port == n.Port && r.transport == n.Tunnel && r.config == sha256.Sum256([]byte(n.TunnelCfg))
}

// A saved assignment alone is not evidence. After restart, replacement or
// expiry there is no grace even if the last DNS observation is still on disk.
func (b *Balancer) dnsSticky(n store.Node) bool {
	if n.Health != store.HealthUnverified {
		return false
	}
	b.recoveryMu.Lock()
	defer b.recoveryMu.Unlock()
	r := b.recovery[n.ID]
	return r != nil && r.same(n) && time.Now().Before(r.stickyUntil)
}

func (c *Controller) ProbeStatus(n store.Node) ProbeStatus {
	if c == nil || c.bal == nil || !n.Enabled {
		return ProbeStatus{}
	}
	b := c.bal
	b.recoveryMu.Lock()
	defer b.recoveryMu.Unlock()
	run := b.recovery[n.ID]
	if run == nil || !run.same(n) {
		return ProbeStatus{}
	}
	out := run.ProbeStatus
	if !store.RouteUnavailable(n.Health) || !time.Now().Before(run.expires) {
		out.Recovery = 0
	}
	return out
}

func dnsSkip(reason string) bool {
	return reason == DNSEndpoint || reason == DNSPathUnverified || reason == DNSExit
}

func (r *recoveryRun) skip(n store.Node, reason string) {
	if reason != RulesBusy && reason != PathBusy {
		r.Recovery = 0
		if reason != DNSEndpoint {
			r.stickyUntil = time.Time{}
		}
	}
	if r.Skip != reason && !dnsSkip(reason) {
		logf("probe %s: пропуск %s, восстановление %d/3", n.ID, reason, r.Recovery)
	}
	r.Skip, r.SkippedAt = reason, time.Now().Unix()
}
