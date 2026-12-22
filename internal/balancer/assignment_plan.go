package balancer

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/kambarro/xkit-panel/internal/store"
)

// A placement owns its simulated load; cached observations are never reservations.
type placement struct {
	in     *routingInputs
	bs     store.BalancerSettings
	online map[string]bool
	loads  map[string]NodeLoad
}

func newPlacement(in *routingInputs, online map[string]bool, last map[string]NodeLoad) *placement {
	p := &placement{in: in, bs: in.policy, online: online, loads: SnapshotLoads(in.nodes, in.current, online, in.policy.DefaultCapacity)}
	if p.loads == nil {
		p.loads = copyLoads(last)
	}
	return p
}
func (p *placement) bump(n *store.Node, delta int) {
	p.loads[n.ID] = loadFor(*n, max(0, p.loads[n.ID].Clients+delta), p.bs.DefaultCapacity)
}

type promoteFunc func(cur, best *store.Node) bool

// Move active evacuees first. Offline choices then share a cached winner per country.
func (p *placement) plan(failed map[string]bool, frozen map[string]bool, promote promoteFunc) []store.Assignment {
	var changes []store.Assignment
	winners := map[string]*store.Node{}
	for _, active := range []bool{true, false} {
		for _, cl := range p.in.clients {
			if !cl.Enabled || p.online[cl.Email] != active {
				continue
			}
			cur := p.in.base[cl.Email]
			var n *store.Node
			if cur != nil {
				n = p.in.nodeByID[cur.NodeID]
			}
			emergency := n != nil && (!n.Enabled || n.Health == "down" || n.Billing.Limited())
			if failed != nil && (!emergency || !failed[n.ID]) {
				continue
			}
			best, ok := winners[cl.Country]
			if !ok {
				best = pick(p.in.nodes, cl.Country, p.loads, p.bs, true)
				winners[cl.Country] = best
			}
			if best == nil {
				continue
			}
			country := cl.Country
			if cur != nil && store.AnyCountry(country) && store.AnyCountry(cur.Country) {
				country = cur.Country
			}
			a := assignment(cl.Email, country, best)
			if cur != nil && a == *cur {
				continue
			}
			if !emergency && !(n == nil && p.in.recovering) {
				// Missing node identity / failed observation is not a confirmed outage.
				if cur != nil && n == nil {
					continue
				}
				if n != nil && best.ID != n.ID && p.bs.SelectByQuality {
					capacity := p.loads[n.ID].Load >= p.bs.LoadThreshold && p.loads[best.ID].Load < p.loads[n.ID].Load
					home := n.Country != cl.Country && best.Country == cl.Country
					if !capacity && !home && (promote == nil || !promote(n, best)) {
						continue
					}
				}
				if active || p.online == nil || frozen[cl.Email] || p.in.unobserved[strings.ToLower(cl.Email)] {
					continue
				}
			}
			changes = append(changes, a)
			if active {
				if n != nil {
					p.bump(n, -1)
				}
				p.bump(best, 1)
				clear(winners)
			}
		}
	}
	return changes
}

// Revalidate after waiting for the config writer and building the full rules. If the
// decision changed, rebuild once; a continuously changing population waits for next tick.
func (b *Balancer) applyFresh(ctx context.Context, in *routingInputs, observed map[string]bool, plan func(map[string]bool) []store.Assignment, reconcileEmpty bool) (int, error) {
	changes := plan(observed)
	for range 2 {
		if len(changes) == 0 && !reconcileEmpty {
			return 0, nil
		}
		verify := func() error {
			fresh, _ := ReadOnline(ctx, b.xray)
			if (observed == nil) == (fresh == nil) && maps.Equal(observed, fresh) {
				return nil
			}
			observed = fresh
			updated := plan(fresh)
			if slices.Equal(changes, updated) {
				return nil
			}
			changes = updated
			return errSessionChanged
		}
		err := b.applyBatch(ctx, in, changes, verify)
		if errors.Is(err, errSessionChanged) {
			continue
		}
		if err != nil {
			return 0, err
		}
		return len(changes), nil
	}
	return 0, errSessionChanged
}
