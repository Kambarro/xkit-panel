// Package balancer — assignment-движок XKIT Panel (control plane).
// Алгоритм владельца: нода = приоритет + цена. Первичное подключение → лучшая живая
// незагруженная нода страны; загружена → следующая по приоритету; отвал → failover на
// живую ноду ТОЙ ЖЕ страны; все ноды страны мертвы → fallback другая страна.
// Sticky: assignment детерминирован → все соединения клиента на одной ноде.
// Применение через Xray gRPC per-user rules (горячо, без обрыва чужих сессий).
package balancer

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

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

// ReloadSettings — перечитать настройки балансировщика (после изменения админом).
func (b *Balancer) ReloadSettings() {
	bs, err := b.store.BalancerSettingsChecked()
	if err != nil {
		return
	}
	b.ApplySettings(bs)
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
		if !n.Enabled || n.Health == "down" || n.Billing.Limited() {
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
	in, err := loadRoutingInputs(b.store)
	if err != nil {
		return nil, err
	}
	n := pick(in.nodes, country, loads, in.policy, true)
	if n == nil {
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
		if cur := in.nodeByID[old.NodeID]; cur != nil && cur.Enabled && cur.Health != "down" && !cur.Billing.Limited() {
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
	in, err := loadRoutingInputs(b.store)
	if err != nil {
		return 0, err
	}
	online, _ := ReadOnline(ctx, b.xray)
	return b.applyFresh(ctx, in, online, func(seen map[string]bool) []store.Assignment {
		return newPlacement(in, seen, loads).plan(failed, nil, nil)
	}, true)
}

// RecordProbe записывает результат health-пробы ноды. N=3 подряд неудач → down.
// Восстановление с гистерезисом: одна удачная проба → alive (но sticky не дёргаем автоматически).
func (b *Balancer) RecordProbe(ctx context.Context, nodeID string, ok bool) (becameDown bool, err error) {
	var health string
	var fails int
	err = b.store.DB().QueryRow(`SELECT health,health_fails FROM nodes WHERE id=?`, nodeID).Scan(&health, &fails)
	if err != nil {
		return false, err
	}
	if ok {
		if health == "down" {
			b.store.AddEvent("node_up", "ok", fmt.Sprintf("нода %s восстановилась", nodeID), fmt.Sprintf(`{"node":%q}`, nodeID))
		}
		return false, b.store.SetNodeHealth(nodeID, "alive", 0)
	}
	fails++
	if fails >= b.policy().FailsToDown && health != "down" {
		if err := b.store.SetNodeHealth(nodeID, "down", fails); err != nil {
			return false, err
		}
		b.store.AddEvent("node_down", "error", fmt.Sprintf("нода %s недоступна, неудачных проверок подряд: %d", nodeID, fails), fmt.Sprintf(`{"node":%q}`, nodeID))
		return true, nil
	}
	return false, b.store.SetNodeHealth(nodeID, health, fails)
}
