package balancer

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/store"
	"sync"
	"time"
)

const probeWorkers = 2

// SetPathProbe supplies verified results; unhandled probes have no socket fallback. Workers may call it concurrently.
func (c *Controller) SetPathProbe(fn func(context.Context, store.Node) (handled, ok bool, rtt float64)) {
	c.mu.Lock()
	c.pathProbe = fn
	c.mu.Unlock()
}

type probeResult struct {
	node      store.Node
	known, ok bool
	latency   float64
}

func (c *Controller) probeOne(ctx context.Context, n store.Node, awg bool, timeout int) probeResult {
	r := probeResult{node: n}
	c.mu.Lock()
	probe := c.pathProbe
	c.mu.Unlock()
	child, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	if probe != nil {
		r.known, r.ok, r.latency = probe(child, n)
	} else if awg && c.ProbeAWG != nil {
		r.known = true
		r.ok, r.latency = c.ProbeAWG(child, n.ID)
	}
	// Late success is inconclusive; two network timeouts still prove failure.
	deadline, _ := child.Deadline()
	if ctx.Err() != nil || r.ok && (child.Err() != nil || !time.Now().Before(deadline)) {
		r.known = false
	}
	if !r.known || !r.ok || !(r.latency > 0 && r.latency < float64(timeout)*1000) {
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
