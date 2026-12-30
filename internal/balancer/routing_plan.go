package balancer

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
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
	policy         store.BalancerSettings
	clients        []store.Client
	nodes          []store.Node
	assignments    []store.Assignment
	byEmail        map[string][]store.Assignment
	nodeByID       map[string]*store.Node
	countryByEmail map[string]string
	base           map[string]*store.Assignment
	current        []store.CurrentAssignment
	levels         map[string]int
	always         routing.AlwaysRules
	mode           string
	hasNodes       bool
	datFile        string
	managedAWG     bool
	recovering     bool
	unobserved     map[string]bool
	dnsSticky      map[string]bool
	paths          map[string]store.AssignmentPath
	leases         map[string]*store.AssignmentLease
	withheld       map[string]store.AssignmentPath
}

func loadRoutingInputs(st *store.Store) (*routingInputs, error) {
	in := &routingInputs{}
	var err error
	if in.policy, err = st.BalancerSettingsChecked(); err != nil {
		return nil, fmt.Errorf("load routing settings: %w", err)
	}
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
	if in.always, err = st.AlwaysRulesChecked(); err != nil {
		return nil, fmt.Errorf("load owner rules: %w", err)
	}
	if in.mode == "antifilter" {
		af := st.AntifilterState()
		if af.DatFile == "" || af.PrefixCount == 0 {
			in.mode = "ru-direct"
		} else {
			in.datFile = af.DatFile
		}
	}
	if in.levels, err = st.AdsBlockLevels(); err != nil {
		return nil, fmt.Errorf("load ads levels: %w", err)
	}
	// Managed relays report their flow lifetime alongside Xray sessions.
	// Do not infer a disconnection for unobservable legacy peers.
	if awg.Enabled && !awg.Managed {
		rows, err := st.DB().Query(`SELECT email FROM awg_peers WHERE enabled=1`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		in.unobserved = make(map[string]bool)
		for rows.Next() {
			var email string
			if err := rows.Scan(&email); err != nil {
				return nil, err
			}
			in.unobserved[strings.ToLower(email)] = true
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	in.nodeByID = make(map[string]*store.Node, len(in.nodes))
	for i := range in.nodes {
		in.nodeByID[in.nodes[i].ID] = &in.nodes[i]
	}
	in.byEmail = make(map[string][]store.Assignment, len(in.clients))
	for _, a := range in.assignments {
		in.byEmail[a.Email] = append(in.byEmail[a.Email], a)
	}
	in.countryByEmail = make(map[string]string, len(in.clients))
	in.base = make(map[string]*store.Assignment, len(in.clients))
	for _, cl := range in.clients {
		in.countryByEmail[cl.Email] = cl.Country
		if a := store.BaseAssignment(in.byEmail[cl.Email], cl.Country); a != nil {
			in.base[cl.Email] = a
			in.current = append(in.current, store.CurrentAssignment{Email: cl.Email, Enabled: cl.Enabled, NodeID: a.NodeID})
		}
	}
	return in, nil
}

// Exhaustion is not solo mode. A mixed pool of failed and over-budget nodes
// must not silently send node-only traffic through the master's default route.
func (in *routingInputs) budgetBlocked() bool {
	if in.mode == "solo" || !in.hasNodes {
		return false
	}
	limited := false
	for _, n := range in.nodes {
		if !n.Enabled {
			continue
		}
		if n.Billing.Limited() {
			limited = true
			continue
		}
		if !store.RouteUnavailable(n.Health) {
			return false
		}
	}
	return limited
}

func (in *routingInputs) allUnavailable() bool {
	if in.mode == "solo" {
		return false
	}
	down := false
	for _, n := range in.nodes {
		if n.Enabled {
			if !store.RouteUnavailable(n.Health) {
				return false
			}
			down = true
		}
	}
	return down
}

func isRoutingGuard(tag string) bool {
	return strings.HasPrefix(tag, "budget-deny-") || strings.HasPrefix(tag, "node-deny-")
}

func (in *routingInputs) target(a *store.Assignment) *store.Node {
	if a == nil {
		return nil
	}
	n := in.nodeByID[a.NodeID]
	if n == nil || !n.Enabled || n.Billing.Limited() || n.Health == "down" {
		return nil
	}
	// Never apply the grace period to a new country or a proposed placement.
	if n.Health == store.HealthUnverified && (!in.dnsSticky[n.ID] || a != in.base[a.Email] || !store.SameCountry(a.Country, in.countryByEmail[a.Email])) {
		return nil
	}
	return n
}

// A sync or point assignment can precede the recovery tick. Keep the live
// fallback behind valid routes until the last stranded client has a target.
func (b *Balancer) routingInputs(ctx context.Context) (*routingInputs, error) {
	in, err := loadRoutingInputs(b.store)
	if err == nil {
		err = b.checkAssignmentPaths(ctx, in)
	}
	if err != nil || b.xray == nil || in.mode == "solo" {
		return in, err
	}
	for _, n := range in.nodes {
		if _, explicit := in.paths[n.ID]; !explicit && b.dnsSticky(n) {
			if in.dnsSticky == nil {
				in.dnsSticky = make(map[string]bool)
			}
			in.dnsSticky[n.ID] = true
		}
	}
	// Never require a live RPC before saving a guard for an offline restart.
	// Retry through recovery even if the original sticky row is usable again.
	in.recovering = b.checkGuard || in.budgetBlocked() || in.allUnavailable() || slices.ContainsFunc(in.clients, func(cl store.Client) bool {
		return cl.Enabled && in.target(in.base[cl.Email]) == nil
	})
	return in, nil
}

// userRules selects the client's canonical assignment, not every historical country row.
// A proposed assignment is evaluated without first changing the database.
func (in *routingInputs) userRules(proposed []store.Assignment) ([]*router.RoutingRule, []any, error) {
	pb, jsonRules, err := adsBlockUserRules(in.clients, in.levels)
	if err != nil {
		return nil, nil, err
	}
	if in.mode == "solo" && !in.managedAWG {
		return pb, jsonRules, nil
	}
	var awgAssigned []any
	overrides := make(map[string]*store.Assignment, len(proposed))
	for i := range proposed {
		a := &proposed[i]
		country := in.countryByEmail[a.Email]
		base := in.base[a.Email]
		if base == nil || store.SameCountry(a.Country, country) || !store.SameCountry(base.Country, country) {
			overrides[a.Email] = a
		}
	}
	var blockedDom, blockedIP []string
	if in.mode == "antifilter" {
		blockedDom = []string{"ext:geosite-ru-only.dat:ru-blocked"}
		blockedIP = []string{"ext:" + in.datFile + ":xkit-blocked"}
	}
	pd, pi := routing.XrayTokens(in.always.ProxyTokens())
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
	pending := false
	for _, cl := range in.clients {
		email := cl.Email
		base := overrides[email]
		if base == nil {
			base = in.base[email]
		}
		if !cl.Enabled {
			continue
		}
		node := in.target(base)
		if node == nil {
			pending = true
			continue
		}
		if in.managedAWG {
			m := ruleToJSON("peer:"+email, email, node.ID, nil, nil)
			awgAssigned = append(awgAssigned, scopeManagedAWG(m))
		}
		if in.mode == "solo" {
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
		if in.mode != "antifilter" {
			if err := add(fmt.Sprintf("c:%s:%s", email, cl.Country), email, base.NodeID, nil, nil); err != nil {
				return nil, nil, err
			}
			continue
		}
	}
	budget := in.budgetBlocked()
	if budget || in.allUnavailable() || pending && in.mode != "solo" && in.hasNodes {
		prefix := "node-deny-"
		if budget {
			prefix = "budget-deny-"
		}
		// Cover unassigned and newly connected clients too. Keep explicit proxy
		// rules ahead of RU, but never override the owner's blocks or direct rules.
		var guard []any
		deny := func(tag, field string, values []string) {
			if len(values) > 0 {
				guard = append(guard, map[string]any{"type": "field", "ruleTag": prefix + tag, "outboundTag": "blackhole", field: values})
			}
		}
		deny("proxy-domain", "domain", pd)
		deny("proxy-ip", "ip", pi)
		if in.mode == "antifilter" {
			deny("af-domain", "domain", blockedDom)
			deny("af-ip", "ip", blockedIP)
		} else {
			guard = append(guard, map[string]any{"type": "field", "ruleTag": prefix + "rest", "outboundTag": "blackhole", "port": "0-65535"})
		}
		data, err := json.Marshal(map[string]any{"rules": guard})
		if err != nil {
			return nil, nil, err
		}
		parsed, err := xray.ParseRoutingConfig(string(data))
		if err != nil {
			return nil, nil, err
		}
		pb = append(pb, parsed.Rule...)
		jsonRules = append(jsonRules, guard...)
	}
	if in.managedAWG {
		return in.withManagedAWGPolicy(pb, jsonRules, awgAssigned)
	}
	return pb, jsonRules, nil
}
