package nodesapi

import (
	"math"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
)

// Usage keeps the legacy clients field for saved assignments. Online and
// load are both null on a missing sample, distinct from a measured zero.
type Usage struct {
	Clients int  `json:"clients"`
	Online  *int `json:"online_clients"`
	Load    *int `json:"load"`
}

func NodeUsage(nodes []store.Node, cur []store.CurrentAssignment, online map[string]bool, defaultCapacity int) map[string]Usage {
	assigned := store.AssignedCounts(cur)
	loads := balancer.SnapshotLoads(nodes, cur, online, defaultCapacity)
	result := make(map[string]Usage, len(nodes))
	for _, n := range nodes {
		u := Usage{Clients: assigned[n.ID]}
		if v, ok := loads[n.ID]; ok {
			pct := int(math.Round(100 * v.Load))
			u.Online = &v.Clients
			u.Load = &pct
		}
		result[n.ID] = u
	}
	return result
}
