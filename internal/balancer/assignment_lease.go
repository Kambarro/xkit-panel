package balancer

import (
	"context"
	"errors"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Manual failover must use the same in-process evidence as the probe loop.
func (c *Controller) FailoverNode(ctx context.Context, nodeID string, loads map[string]NodeLoad) (int, error) {
	return c.bal.FailoverNode(ctx, nodeID, loads)
}

// Project expiry only onto this routing snapshot. Never synthesize a probe,
// mutate the persisted RTT/health, or let a pending tick resurrect ALIVE.
func (b *Balancer) checkAssignmentPaths(ctx context.Context, in *routingInputs) error {
	paths, err := b.store.AssignmentPaths(ctx, "")
	if err != nil || len(paths) == 0 {
		return err
	}
	in.paths = paths
	in.leases = make(map[string]*store.AssignmentLease)
	in.withheld = make(map[string]store.AssignmentPath)
	b.recoveryMu.Lock()
	defer b.recoveryMu.Unlock()
	now := time.Now()
	for i := range in.nodes {
		n := &in.nodes[i]
		path, required := paths[n.ID]
		if !required || !n.Enabled || store.RouteUnavailable(n.Health) || n.Billing.Limited() {
			continue
		}
		if r := b.recovery[n.ID]; r != nil && r.same(*n) && now.Before(r.LeaseUntil) && r.lease.Matches(path, now) {
			in.leases[n.ID] = r.lease
		} else {
			n.Health = store.HealthUnverified
			in.withheld[n.ID] = path
		}
	}
	return nil
}

var errLeaseChanged = errors.New("assignment: DNS path no longer confirmed")

// Check before publication and again after the live RPC. No network while
// holding the evidence lock or the assignment transaction.
func (b *Balancer) checkLeaseWrites(in *routingInputs, writes []store.AssignmentChange) error {
	b.recoveryMu.Lock()
	defer b.recoveryMu.Unlock()
	return b.checkLeaseWritesLocked(in, writes)
}

func (b *Balancer) checkLeaseWritesLocked(in *routingInputs, writes []store.AssignmentChange) error {
	now := time.Now()
	for _, w := range writes {
		if path, required := in.paths[w.NodeID]; required {
			r := b.recovery[w.NodeID]
			if r == nil || r.lease != w.Lease || !now.Before(r.LeaseUntil) || !w.Lease.Matches(path, now) {
				return errLeaseChanged
			}
		}
		if w.UnverifiedSource != (store.AssignmentPath{}) {
			if r := b.recovery[w.FailedSource]; r != nil && now.Before(r.LeaseUntil) && r.lease.Matches(w.UnverifiedSource, now) {
				return errLeaseChanged
			}
		}
	}
	return nil
}

func (b *Balancer) commitAssignments(ctx context.Context, in *routingInputs, writes []store.AssignmentChange) error {
	if len(in.paths) > 0 && len(writes) > 0 {
		b.recoveryMu.Lock()
		defer b.recoveryMu.Unlock()
		if err := b.checkLeaseWritesLocked(in, writes); err != nil {
			return err
		}
	}
	return b.store.SetAssignmentBatch(ctx, writes)
}
