// Package balancer — assignment-движок XKIT Panel (control plane).
// Алгоритм владельца: нода = приоритет + цена. Первичное подключение → лучшая живая
// незагруженная нода страны; загружена → следующая по приоритету; отвал → failover на
// живую ноду ТОЙ ЖЕ страны; все ноды страны мертвы → fallback другая страна.
// Sticky: assignment детерминирован → все соединения клиента на одной ноде.
// Применение через Xray gRPC per-user rules (горячо, без обрыва чужих сессий).
package balancer

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

const (
	FailsToDown    = 3    // неудач подряд → нода down (паттерн Kitsune, гистерезис)
	LoadThreshold  = 0.80 // загрузка >80% → нода считается загруженной, идём дальше
	StatusSticky   = "sticky"
	StatusFailover = "failover"
)

var ErrNoAliveNode = errors.New("no alive node")

type Balancer struct {
	store           *store.Store
	xray            *xray.Client
	checkGuard      bool // under LockRules; recheck until Xray no longer reports budget-deny
	recoveryMu      sync.Mutex
	recovery        map[string]*recoveryRun
	settingsMu      sync.RWMutex
	defaultCapacity int
	// настраиваемые параметры (из store settings, админ вкладка Балансировщик)
	LoadThreshold   float64
	FailsToDown     int
	SelectByQuality bool // выбирать ноду по quality-score (latency/uptime/load), а не только priority
}

func New(s *store.Store, x *xray.Client) *Balancer {
	bs := s.BalancerSettings()
	return &Balancer{store: s, xray: x, LoadThreshold: bs.LoadThreshold, FailsToDown: bs.FailsToDown, SelectByQuality: bs.SelectByQuality, defaultCapacity: bs.DefaultCapacity}
}

// ApplySettings publishes the same validated snapshot as the controller.
func (b *Balancer) ApplySettings(bs store.BalancerSettings) {
	b.settingsMu.Lock()
	defer b.settingsMu.Unlock()
	b.defaultCapacity = bs.DefaultCapacity
	b.LoadThreshold = bs.LoadThreshold
	b.FailsToDown = bs.FailsToDown
	b.SelectByQuality = bs.SelectByQuality
}

// NodeLoad — загрузка ноды (доля, может превышать 1) + число онлайн-клиентов.
type NodeLoad struct {
	NodeID  string
	Load    float64
	Clients int
}

func (b *Balancer) policy() store.BalancerSettings {
	b.settingsMu.RLock()
	defer b.settingsMu.RUnlock()
	return store.BalancerSettings{LoadThreshold: b.LoadThreshold, FailsToDown: b.FailsToDown, SelectByQuality: b.SelectByQuality, DefaultCapacity: b.defaultCapacity}
}

// pick chooses among matching live nodes first; fallback uses the entire remaining pool.
// ForecastSnapshot previews a fresh placement, never changing active sessions.
func ForecastSnapshot(nodes []store.Node, loads map[string]NodeLoad, bs store.BalancerSettings) map[string]string {
	if loads == nil {
		return nil
	}
	out := make(map[string]string)
	groups := map[string][]store.Node{"any": nodes}
	for _, n := range nodes {
		if !store.AnyCountry(n.Country) {
			groups[n.Country] = append(groups[n.Country], n)
		}
	}
	for country, ns := range groups {
		if n := pick(ns, country, loads, bs, false); n != nil {
			out[country] = n.Name
			if n.Name == "" {
				out[country] = n.ID
			}
		}
	}
	return out
}

func pick(nodes []store.Node, country string, loads map[string]NodeLoad, bs store.BalancerSettings, fallback bool) *store.Node {
	var best *store.Node
	for i := range nodes {
		n := &nodes[i]
		if !n.Enabled || n.Health != "alive" || n.Billing.Limited() {
			continue
		}
		preferred := store.AnyCountry(country) || country == n.Country
		if !preferred && !fallback {
			continue
		}
		if best != nil {
			bestPreferred := store.AnyCountry(country) || country == best.Country
			if preferred != bestPreferred {
				if preferred {
					best = n
				}
				continue
			}
			if !better(n, best, loads, bs) {
				continue
			}
		}
		best = n
	}
	return best
}
func better(n, cur *store.Node, loads map[string]NodeLoad, bs store.BalancerSettings) bool {
	a, b := loads[n.ID].Load, loads[cur.ID].Load
	if (a >= bs.LoadThreshold || b >= bs.LoadThreshold) && a != b {
		return a < b
	}
	if bs.SelectByQuality && n.QualityScore != cur.QualityScore {
		return n.QualityScore > cur.QualityScore
	}
	if n.Priority != cur.Priority {
		return n.Priority < cur.Priority
	}
	if n.Price != cur.Price {
		return n.Price < cur.Price
	}
	return n.ID < cur.ID
}
func (b *Balancer) PickNode(country string, loads map[string]NodeLoad) (*store.Node, error) {
	ns, err := b.store.AllNodesFull()
	if err != nil {
		return nil, err
	}
	bs, err := b.store.BalancerSettingsChecked()
	if err != nil {
		return nil, err
	}
	if err := b.checkAssignmentPaths(context.Background(), &routingInputs{nodes: ns}); err != nil {
		return nil, err
	}
	return pick(ns, country, loads, bs, false), nil
}
func assignment(email, country string, n *store.Node) store.Assignment {
	a := store.Assignment{Email: email, Country: country, NodeID: n.ID, RuleTag: fmt.Sprintf("c:%s:%s", email, country), Status: StatusSticky}
	if !store.AnyCountry(country) && country != n.Country {
		a.Status = StatusFailover
		a.FailoverFrom = country
	}
	return a
}
func (b *Balancer) Assign(ctx context.Context, email, country string, loads map[string]NodeLoad) (*store.Assignment, error) {
	if b.xray != nil {
		b.xray.LockRules()
		defer b.xray.UnlockRules()
	}
	online, _ := ReadOnline(ctx, b.xray)
	return b.assignLocked(ctx, email, country, loads, online)
}
func (b *Balancer) assignLocked(ctx context.Context, email, country string, loads map[string]NodeLoad, online map[string]bool) (*store.Assignment, error) {
	in, err := b.routingInputs(ctx)
	if err != nil {
		return nil, err
	}
	n := pick(in.nodes, country, loads, in.policy, true)
	if n == nil {
		// Re-publishing an existing sticky route is not a new placement.
		old := in.base[email]
		if cur := in.target(old); b.xray != nil && cur != nil && (cur.Health == "unknown" || cur.Health == "degraded" || cur.Health == store.HealthUnverified) && store.SameCountry(old.Country, country) {
			if err := b.applyBatch(ctx, in, nil, nil); err != nil {
				return nil, err
			}
			return old, nil
		}
		return nil, fmt.Errorf("%w: %s", ErrNoAliveNode, country)
	}
	if b.xray == nil {
		return nil, fmt.Errorf("assign: Xray unavailable")
	}
	var old *store.Assignment
	for i := range in.byEmail[email] {
		a := &in.byEmail[email][i]
		if store.SameCountry(a.Country, country) {
			old = a
			country = a.Country
			break
		}
	}
	// A repeated Push is not a request to interrupt a session. Explicit country
	// changes create a different key; speculative quality moves belong to reevaluate.
	var check func() error
	if old != nil && old.NodeID != n.ID {
		if cur := in.target(old); cur != nil {
			allowed := online != nil && !online[email] && !in.unobserved[strings.ToLower(email)] && (loads[cur.ID].Load >= in.policy.LoadThreshold || cur.Country != country && n.Country == country)
			if !allowed {
				n = cur
			} else {
				check = func() error {
					seen, err := ReadOnline(ctx, b.xray)
					if err != nil || seen[email] {
						return errSessionChanged
					}
					return nil
				}
			}
		}
	}
	a := assignment(email, country, n)
	var changes []store.Assignment
	if old == nil || *old != a {
		changes = []store.Assignment{a}
	}
	if err := b.applyBatch(ctx, in, changes, check); err != nil {
		if errors.Is(err, errSessionChanged) {
			return old, nil
		}
		return nil, err
	}
	if len(changes) > 0 {
		b.store.AddEvent("assign", "info", fmt.Sprintf("%s → %s (%s)", email, n.ID, n.Country), fmt.Sprintf(`{"email":%q,"node":%q}`, email, n.ID))
	}
	return &a, nil
}

// FailoverNode acts only on confirmed down/disabled nodes, including online clients.
func (b *Balancer) FailoverNode(ctx context.Context, nodeID string, loads map[string]NodeLoad) (int, error) {
	return b.failoverNodes(ctx, map[string]bool{nodeID: true}, loads)
}
func (b *Balancer) failoverNodes(ctx context.Context, failed map[string]bool, loads map[string]NodeLoad) (int, error) {
	if b.xray == nil {
		return 0, fmt.Errorf("невозможно перенести клиентов: Xray недоступен")
	}
	b.xray.LockRules()
	defer b.xray.UnlockRules()
	in, err := b.routingInputs(ctx)
	if err != nil {
		return 0, err
	}
	online, _ := ReadOnline(ctx, b.xray)
	return b.applyFresh(ctx, in, online, func(seen map[string]bool) []store.Assignment {
		return newPlacement(in, seen, loads).plan(failed, nil, nil)
	}, true)
}

// Recovery requires consecutive proofs for the same endpoint. A panel restart
// loses the streak, never the persisted down state.
func (b *Balancer) RecordProbe(ctx context.Context, nodeID string, ok bool) (bool, error) {
	n := store.Node{ID: nodeID}
	if err := b.store.DB().QueryRowContext(ctx, `SELECT host,port,tunnel,tunnel_cfg,health,health_fails FROM nodes WHERE id=? AND enabled=1`, nodeID).Scan(&n.Host, &n.Port, &n.Tunnel, &n.TunnelCfg, &n.Health, &n.HealthFails); err != nil {
		return false, err
	}
	state, err := b.recordProbe(ctx, &probeResult{node: n, run: b.probeRun(n.ID), known: true, ok: ok}, false, 0)
	return state == "down" && n.Health != "down", err
}

func (b *Balancer) recordProbe(ctx context.Context, result *probeResult, stalled bool, window time.Duration) (string, error) {
	b.recoveryMu.Lock()
	defer b.recoveryMu.Unlock()
	n, ok, run := result.node, result.ok, result.run
	if run == nil || b.recovery[n.ID] != run {
		return "", errors.New("probe: node toggled")
	}
	if !run.same(n) {
		run.lease.Revoke()
		*run = recoveryRun{host: n.Host, transport: n.Tunnel, port: n.Port, config: sha256.Sum256([]byte(n.TunnelCfg))}
	}
	now := time.Now()
	// An observation can expire in the worker queue. A busy slot must not
	// preserve the previous lease indefinitely or turn expiry into a sample.
	if result.known || dnsSkip(result.skip) {
		run.lease.Revoke()
		run.lease = nil
		run.LeaseUntil = result.leaseUntil
	}
	if ctx.Err() == nil && (!result.known || ok) && !run.LeaseUntil.IsZero() && !now.Before(run.LeaseUntil) {
		result.known, result.ok, result.skip = false, false, DNSPathUnverified
	}
	if result.known && ok && n.Health == store.HealthUnverified && result.route == [32]byte{} {
		run.skip(n, CheckUnavailable)
		return "", errors.New("probe: missing route identity")
	}
	// Only confirmed probes extend freshness. A busy tick neither counts nor
	// erases fresh successes. Never join evidence across two different paths.
	if !store.RouteUnavailable(n.Health) || (!run.expires.IsZero() && !now.Before(run.expires)) {
		run.Recovery = 0
	}
	// Keep only a recently verified copy of this exact outbound. Contention
	// cannot renew trust, and real failures or route changes revoke it.
	if result.known && (!ok || stalled || result.route != run.route) ||
		result.skip == DNSEndpoint && result.route != run.route {
		run.stickyUntil = time.Time{}
	}
	if !result.known {
		run.skip(n, result.skip)
		if !dnsSkip(result.skip) || store.RouteUnavailable(n.Health) {
			return n.Health, nil
		}
		// Withhold admission immediately, but never count a missing DNS
		// answer as either a failed or successful tunnel exchange.
		return b.saveHealth(ctx, n, run, store.HealthUnverified, n.HealthFails)
	}
	if !stalled || !ok {
		run.Skip, run.SkippedAt = "", 0
	}
	state, fails := "alive", 0
	if stalled && ok {
		state = "degraded"
		if store.RouteUnavailable(n.Health) {
			state = n.Health
		}
		run.skip(n, "session_stalled")
	} else if !ok {
		fails = n.HealthFails + 1
		state = "degraded"
		if n.Health == store.HealthUnverified {
			state = n.Health
		}
		if n.Health == "down" || fails >= b.policy().FailsToDown {
			state = "down"
		}
		run.Recovery = 0
	} else if store.RouteUnavailable(n.Health) {
		if run.route != result.route {
			run.Recovery = 0
		}
		run.route = result.route
		run.Recovery++
		if window > 0 {
			run.expires = now.Add(window)
		}
		if run.Recovery < 3 {
			state = n.Health
		} else {
			run.Recovery = 0
		}
	}
	state, err := b.saveHealth(ctx, n, run, state, fails)
	if err == nil && state == "alive" && result.route != [32]byte{} && !result.leaseUntil.IsZero() {
		run.lease = result.lease
		if run.lease == nil {
			paths, e := b.store.AssignmentPaths(ctx, n.ID)
			if e != nil {
				return state, e
			}
			run.lease = paths[n.ID].Lease(result.leaseUntil)
		}
	}
	if err == nil && state == "alive" && result.route != [32]byte{} && window > 0 && result.leaseUntil.IsZero() {
		run.route = result.route
		run.stickyUntil = now.Add(min(window, time.Minute))
	}
	return state, err
}

func (b *Balancer) saveHealth(ctx context.Context, n store.Node, run *recoveryRun, state string, fails int) (string, error) {
	// A response for the superseded tunnel must not mark its replacement up or down.
	res, err := b.store.DB().ExecContext(ctx, `UPDATE nodes SET health=?,health_fails=?,updated_at=strftime('%s','now') WHERE id=? AND enabled=1 AND host=? AND port=? AND tunnel=? AND tunnel_cfg=? AND health=? AND health_fails=? AND health!='provisioning'`, state, fails, n.ID, n.Host, n.Port, n.Tunnel, n.TunnelCfg, n.Health, n.HealthFails)
	if err != nil {
		run.skip(n, CheckUnavailable)
		return "", err
	}
	if count, e := res.RowsAffected(); e != nil || count != 1 {
		run.skip(n, PathChanged)
		return "", errors.New("probe: node changed")
	}
	down := state == "down" && n.Health != "down"
	if down {
		b.store.AddEvent("node_down", "error", fmt.Sprintf("VPN через ноду %s недоступен, неудачных проверок подряд: %d", n.ID, fails), fmt.Sprintf(`{"node":%q}`, n.ID))
	}
	if state == "alive" && n.Health == "down" {
		b.store.AddEvent("node_up", "ok", fmt.Sprintf("VPN через ноду %s восстановлен", n.ID), fmt.Sprintf(`{"node":%q}`, n.ID))
	}
	return state, nil
}
