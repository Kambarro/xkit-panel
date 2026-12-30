package balancer

import (
	"context"
	"fmt"
	"html"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

type capacityEpisode struct {
	mu           sync.Mutex
	retryAt      time.Time
	logged, sent bool
}

type capacityNotice struct {
	episode     *capacityEpisode
	id, message string
	cooldown    time.Duration
}

// Only the final measured snapshot counts, never reservations from plan or cached loads.
func (c *Controller) capacityAlertsLocked(in *routingInputs, measured map[string]NodeLoad) []capacityNotice {
	var alerts []capacityNotice
	active := make(map[string]*capacityEpisode)
	for _, n := range in.nodes {
		l := measured[n.ID]
		if l.Load <= 1 || !n.Enabled || store.RouteUnavailable(n.Health) || n.Billing.Limited() || in.mode == "solo" {
			continue
		}
		episode := c.overCapacity[n.ID]
		if episode == nil {
			episode = &capacityEpisode{}
		}
		active[n.ID] = episode
		name := n.Name
		if name == "" {
			name = n.ID
		}
		msg := fmt.Sprintf("Нода %s: превышена расчётная ёмкость. Клиентов онлайн: %d/%d (%.6g%%). Подключения не ограничены ёмкостью.", name, l.Clients, nodeCapacity(n, in.policy.DefaultCapacity), l.Load*100)
		alerts = append(alerts, capacityNotice{episode, n.ID, msg, time.Duration(in.policy.NotifyCooldownMin) * time.Minute})
	}
	c.overCapacity = active
	return alerts
}

func (c *Controller) notifyCapacity(ctx context.Context, a capacityNotice) {
	// Another reevaluation may already be sending this episode. Never wait for it.
	e := a.episode
	if !e.mu.TryLock() {
		return
	}
	defer e.mu.Unlock()
	if time.Now().Before(e.retryAt) || e.logged && e.sent {
		return
	}
	if !e.logged {
		err := c.store.AddEvent("node_capacity", "warn", a.message, fmt.Sprintf(`{"node":%q}`, a.id))
		e.logged = err == nil
		if err != nil {
			logf("node capacity %s: %v", a.id, err)
		}
	}
	if !e.sent && c.NotifyAdmin != nil {
		e.sent = c.NotifyAdmin(ctx, html.EscapeString(a.message)) == nil
	}
	e.retryAt = time.Now().Add(a.cooldown)
}
