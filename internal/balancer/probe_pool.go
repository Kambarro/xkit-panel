package balancer

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/store"
	"sync"
)

const probeWorkers = 4

// SetPathProbe installs an optional transport override. Workers may call it concurrently.
func (c *Controller) SetPathProbe(fn func(context.Context, store.Node) (handled, ok bool, rtt float64)) {
	c.mu.Lock()
	c.pathProbe = fn
	c.mu.Unlock()
}

type probeResult struct {
	node    store.Node
	ok      bool
	latency float64
}

func (c *Controller) probeOne(ctx context.Context, n store.Node, awg bool, timeout int) probeResult {
	r := probeResult{node: n}
	c.mu.Lock()
	probe := c.pathProbe
	c.mu.Unlock()
	if probe != nil {
		if handled, ok, rtt := probe(ctx, n); handled {
			r.ok, r.latency = ok, rtt
			return r
		}
	}
	if awg { // AWG replaces the node's Xray outbound.
		if c.ProbeAWG != nil {
			r.ok, r.latency = c.ProbeAWG(ctx, n.ID)
		}
	} else {
		r.ok, r.latency = probeNodeTransportContext(ctx, n, timeout)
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
