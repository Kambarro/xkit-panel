package balancer

import (
	"fmt"
	"strings"

	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	router "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
)

// routingInputs is one checked input set shared by assignment, sync and drift checks.
// Separate SQL reads are not a transactional snapshot.
type routingInputs struct {
	clients     []store.Client
	nodes       []store.Node
	assignments []store.Assignment
	levels      map[string]int
	always      routing.AlwaysRules
	mode        string
	hasNodes    bool
	datFile     string
	managedAWG  bool
}

func loadRoutingInputs(st *store.Store) (*routingInputs, error) {
	in := &routingInputs{}
	var err error
	if in.nodes, err = st.AllNodesFull(); err != nil {
		return nil, fmt.Errorf("load routing nodes: %w", err)
	}
	if in.clients, err = st.AllClients(); err != nil {
		return nil, fmt.Errorf("load routing clients: %w", err)
	}
	if in.assignments, err = st.AllAssignments(); err != nil {
		return nil, fmt.Errorf("load routing assignments: %w", err)
	}
	awg, err := st.GetAWGServer()
	if err != nil {
		return nil, fmt.Errorf("load AWG routing mode: %w", err)
	}
	in.managedAWG = awg.Managed
	for _, n := range in.nodes {
		if n.Enabled {
			in.hasNodes = true
			break
		}
	}
	in.mode = st.EffectiveRoutingMode(in.hasNodes)
	in.always = st.AlwaysRules()
	if in.mode == "antifilter" {
		af := st.AntifilterState()
		if af.DatFile == "" || af.PrefixCount == 0 {
			in.mode = "ru-direct"
		} else {
			in.datFile = af.DatFile
		}
	}
	in.levels = make(map[string]int, len(in.clients))
	for _, cl := range in.clients {
		in.levels[cl.Email] = st.AdsBlock(cl.Email)
	}
	return in, nil
}

// userRules selects the client's canonical assignment, not every historical country row.
// A proposed assignment is evaluated without first changing the database.
func (in *routingInputs) userRules(proposed *store.Assignment) ([]*router.RoutingRule, []any, error) {
	pb, jsonRules := adsBlockUserRules(in.clients, in.levels)
	if in.mode == "solo" && !in.managedAWG {
		return pb, jsonRules, nil
	}
	var awgAssigned []any
	assigns := in.assignments
	if proposed != nil {
		assigns = append([]store.Assignment(nil), assigns...)
		found := false
		for i, a := range assigns {
			if a.Email == proposed.Email && a.Country == proposed.Country {
				assigns[i] = *proposed
				found = true
				break
			}
		}
		if !found {
			assigns = append(assigns, *proposed)
		}
	}
	clients := make(map[string]store.Client, len(in.clients))
	for _, cl := range in.clients {
		clients[cl.Email] = cl
	}
	nodes := make(map[string]store.Node, len(in.nodes))
	for _, n := range in.nodes {
		nodes[n.ID] = n
	}
	byEmail := map[string][]store.Assignment{}
	var order []string
	for _, a := range assigns {
		if _, ok := byEmail[a.Email]; !ok {
			order = append(order, a.Email)
		}
		byEmail[a.Email] = append(byEmail[a.Email], a)
	}
	var blockedDom, blockedIP []string
	if in.mode == "antifilter" {
		blockedDom = []string{"ext:geosite-ru-only.dat:ru-blocked"}
		blockedIP = []string{"ext:" + in.datFile + ":xkit-blocked"}
	}
	pd, pi := in.always.ProxyTokens()
	add := func(tag, email, nodeID string, domains, ips []string) error {
		r := &router.RoutingRule{RuleTag: tag, UserEmail: []string{email}, TargetTag: &router.RoutingRule_Tag{Tag: nodeID}}
		var err error
		if len(domains) > 0 {
			if r.Domain, err = geodata.ParseDomainRules(domains, geodata.Domain_Domain); err != nil {
				return fmt.Errorf("routing %s domains: %w", tag, err)
			}
		}
		if len(ips) > 0 {
			if r.Ip, err = geodata.ParseIPRules(ips); err != nil {
				return fmt.Errorf("routing %s IPs: %w", tag, err)
			}
		}
		pb = append(pb, r)
		jsonRules = append(jsonRules, ruleToJSON(tag, email, nodeID, domains, ips))
		return nil
	}
	for _, email := range order {
		cl, ok := clients[email]
		if !ok || !cl.Enabled {
			continue
		}
		list := byEmail[email]
		base := list[0]
		for _, a := range list {
			if a.Country == cl.Country || ((cl.Country == "" || strings.EqualFold(cl.Country, "any")) && (a.Country == "" || strings.EqualFold(a.Country, "any"))) {
				base = a
				break
			}
		}
		node, ok := nodes[base.NodeID]
		if !ok || !node.Enabled || node.Health == "down" {
			continue
		}
		if in.managedAWG {
			m := ruleToJSON(xray.ManagedAWGRulePrefix+"peer:"+email, email, node.ID, nil, nil)
			m["inboundTag"] = []string{xray.ManagedAWGInboundTag}
			awgAssigned = append(awgAssigned, m)
		}
		if in.mode == "solo" {
			continue
		}
		if in.mode != "antifilter" {
			if err := add(fmt.Sprintf("c:%s:%s", email, cl.Country), email, base.NodeID, nil, nil); err != nil {
				return nil, nil, err
			}
			continue
		}
		for _, r := range []struct {
			tag          string
			domains, ips []string
		}{
			{"afpd:" + email, blockedDom, nil}, {"afpi:" + email, nil, blockedIP},
			{"apd:" + email, pd, nil}, {"api:" + email, nil, pi},
		} {
			if len(r.domains) == 0 && len(r.ips) == 0 {
				continue
			}
			if err := add(r.tag, email, base.NodeID, r.domains, r.ips); err != nil {
				return nil, nil, err
			}
		}
	}
	if in.managedAWG {
		return in.withManagedAWGPolicy(pb, jsonRules, awgAssigned)
	}
	return pb, jsonRules, nil
}
