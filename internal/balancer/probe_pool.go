package balancer

import (
	"context"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

const probeWorkers = 2

// SetPathProbe supplies verified results; unhandled probes have no socket fallback. Workers may call it concurrently.
func (c *Controller) SetPathProbe(fn func(context.Context, store.Node) (handled, ok bool, rtt float64)) {
	if fn == nil {
		c.SetCascadeProbe(nil)
		return
	}
	c.SetCascadeProbe(func(ctx context.Context, n store.Node) ProbeObservation {
		known, ok, d := fn(ctx, n)
		return ProbeObservation{Known: known, OK: ok, RTT: d}
	})
}

// ProbeObservation keeps a local skip distinct from a network failure.
// Route is an opaque identity, never sent to the browser or written to disk.
type ProbeObservation struct {
	Known, OK  bool
	RTT        float64
	Skip       string
	Route      [32]byte
	LeaseUntil time.Time // only selected DNS paths, not legacy or AWG
	Lease      *store.AssignmentLease
}

const (
	RulesBusy         = "rules_busy"
	PathBusy          = "path_busy"
	PathChanged       = "path_changed"
	CheckUnavailable  = "checking_unavailable"
	CheckCancelled    = "cancelled"
	DNSEndpoint       = "dns_endpoint"
	DNSPathUnverified = "dns_path_unverified"
)

func (c *Controller) SetCascadeProbe(fn func(context.Context, store.Node) ProbeObservation) {
	c.mu.Lock()
	c.pathProbe = fn
	c.mu.Unlock()
}

type probeResult struct {
	node       store.Node
	leaseUntil time.Time
	lease      *store.AssignmentLease
	known, ok  bool
	latency    float64
	skip       string
	route      [32]byte
	run        *recoveryRun
}

func (c *Controller) probeOne(ctx context.Context, n store.Node, awg bool, timeout int) probeResult {
	r := probeResult{node: n}
	if c.bal != nil {
		r.run = c.bal.probeRun(n.ID)
	}
	c.mu.Lock()
	probe := c.pathProbe
	c.mu.Unlock()
	child, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	if probe != nil {
		obs := probe(child, n)
		r.leaseUntil = obs.LeaseUntil
		r.lease = obs.Lease
		r.known, r.ok, r.latency, r.skip, r.route = obs.Known, obs.OK, obs.RTT, obs.Skip, obs.Route
	} else if awg && c.ProbeAWG != nil {
		r.known = true
		r.ok, r.latency = c.ProbeAWG(child, n.ID)
	}
	// Late success is inconclusive; two network timeouts still prove failure.
	deadline, _ := child.Deadline()
	if ctx.Err() != nil || r.ok && (child.Err() != nil || !time.Now().Before(deadline)) {
		r.known, r.skip = false, CheckCancelled
	} else if r.ok && !(r.latency > 0 && r.latency < float64(timeout)*1000) {
		r.known = false
	}
	if r.skip != "" {
		r.known = false
	}
	if !r.known && r.skip == "" {
		r.skip = CheckUnavailable
	}
	if !r.known || !r.ok {
		r.ok = false
		r.latency = 0
	}
	return r
}

// Only transport I/O runs concurrently. The controller consumes the results
// serially and performs one failover for the entire round.
func (c *Controller) probeResults(ctx context.Context, nodes []store.Node, awg map[string]bool, timeout int) <-chan probeResult {
	count := min(probeWorkers, len(nodes))
	out := make(chan probeResult, count)
	jobs := make(chan store.Node)
	var wg sync.WaitGroup
	for range count {
		wg.Go(func() {
			for n := range jobs {
				if ctx.Err() != nil {
					return
				}
				r := c.probeOne(ctx, n, awg[n.ID], timeout)
				if ctx.Err() != nil {
					// The cancelled worker won't publish. Record only its in-memory skip.
					if r.run != nil && r.skip == CheckCancelled {
						_, _ = c.bal.recordProbe(ctx, &r, false, 0)
					}
					return
				}
				select {
				case out <- r:
				case <-ctx.Done():
					return
				}
			}
		})
	}
	go func() {
		defer close(out)
		defer wg.Wait()
		defer close(jobs)
		for _, n := range nodes {
			select {
			case jobs <- n:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}
