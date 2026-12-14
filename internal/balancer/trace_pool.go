package balancer

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/store"
)

type TraceNode struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Country string   `json:"country"`
	Health  string   `json:"health"`
	Latency float64  `json:"latency_ms"`
	Load    *float64 `json:"load,omitempty"`
}
type TracePool struct {
	Chosen       *TraceNode  `json:"chosen,omitempty"`
	Alternatives []TraceNode `json:"alternatives,omitempty"`
	Known        bool        `json:"known"`
}

// Reuse the production picker with a private candidate slice. Never Assign.
func (c *Controller) TracePool(ctx context.Context, country, tag string) (TracePool, error) {
	var p TracePool
	if tag == "direct" || tag == "blackhole" || tag == "block" {
		return p, nil
	}
	nodes, err := c.store.AllNodesFullContext(ctx)
	if err != nil {
		return p, err
	}
	var chosen *store.Node
	for i := range nodes {
		if nodes[i].ID == tag {
			chosen = &nodes[i]
			break
		}
	}
	if chosen == nil {
		return p, nil
	}
	var loads map[string]NodeLoad
	view := func(n *store.Node) TraceNode {
		v := TraceNode{ID: n.ID, Name: n.Name, Country: n.Country, Health: n.Health, Latency: n.LatencyMs}
		if !n.Enabled {
			v.Health = "disabled"
		}
		if l, ok := loads[n.ID]; ok {
			v.Load = &l.Load
		}
		return v
	}
	v := view(chosen)
	p.Chosen = &v
	online, err := ReadOnline(ctx, c.xray)
	if err != nil {
		return p, ctx.Err()
	}
	bs, err := c.store.BalancerSettingsCheckedContext(ctx)
	if err != nil {
		return p, err
	}
	cur, err := c.store.CurrentAssignmentsContext(ctx)
	if err != nil {
		return p, err
	}
	loads = SnapshotLoads(nodes, cur, online, bs.DefaultCapacity)
	p.Known = true
	v = view(chosen)
	chosen.Enabled = false
	for len(p.Alternatives) < 10 {
		n := pick(nodes, country, loads, bs, true)
		if n == nil {
			break
		}
		p.Alternatives = append(p.Alternatives, view(n))
		n.Enabled = false
	}
	return p, nil
}
