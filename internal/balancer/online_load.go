package balancer

import (
	"context"
	"errors"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

// ReadOnline always asks the core. A second check before changing routes
// must not reuse a cached result, even if it is only milliseconds old.
func ReadOnline(ctx context.Context, xr *xray.Client) (map[string]bool, error) {
	if xr == nil {
		return nil, errors.New("online: Xray unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	users, err := xr.OnlineUsers(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(users))
	for _, email := range users {
		if email == "" {
			return nil, errors.New("online: empty identity")
		}
		seen[email] = true
	}
	return seen, nil
}

// OnlineLoads deliberately distinguishes a successful empty sample from
// unknown status. Never derive occupied slots from saved routes alone.
func OnlineLoads(st *store.Store, online map[string]bool) (map[string]NodeLoad, error) {
	if online == nil {
		return nil, errors.New("online: no sample")
	}
	nodes, err := st.AllNodesFull()
	if err != nil {
		return nil, err
	}
	cur, err := st.CurrentAssignments()
	if err != nil {
		return nil, err
	}
	bs, err := st.BalancerSettingsChecked()
	if err != nil {
		return nil, err
	}
	return SnapshotLoads(nodes, cur, online, bs.DefaultCapacity), nil
}

func nodeCapacity(n store.Node, defaultCapacity int) int {
	cap := n.Capacity
	if cap <= 0 {
		cap = defaultCapacity
	}
	if cap <= 0 {
		cap = 50
	}
	return cap
}

func loadFor(n store.Node, count, defaultCapacity int) NodeLoad {
	cap := nodeCapacity(n, defaultCapacity)
	return NodeLoad{NodeID: n.ID, Clients: count, Load: float64(count) / float64(cap)}
}

// SnapshotLoads is shared with API consumers which already have the rows.
// A user identity selects the base route in routingInputs.userRules. Extra
// country variants visible on the sticky map are not extra online signals.
// Preserve overload ratios for comparison even above 100%.
func SnapshotLoads(nodes []store.Node, cur []store.CurrentAssignment, online map[string]bool, defaultCapacity int) map[string]NodeLoad {
	if online == nil {
		return nil
	}
	out := make(map[string]NodeLoad, len(nodes))
	counts := make(map[string]int, len(nodes))
	for _, a := range cur {
		if a.Enabled && !a.Variant && online[a.Email] {
			counts[a.NodeID]++
		}
	}
	for _, n := range nodes {
		out[n.ID] = loadFor(n, counts[n.ID], defaultCapacity)
	}
	return out
}
