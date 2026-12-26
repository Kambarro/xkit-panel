package balancer

import (
	"context"
	"fmt"
)

// collectNodeTraffic — трафик нод для биллинг-бюджета (P1 #5, Remnawave nodes.md).
// УРОК: NL-ноды с лимитом 20TB — спасает от счетов-сюрпризов хостера.
// Читаем outbound>>>nodeID>>>traffic>>>uplink/downlink (reset=true → дельта за окно),
// накапливаем в nodes.traffic_used_bytes. Сброс по billing_reset_day.
// Вызывается в enforce (раз в минуту) — reset=true даёт дельту с прошлого вызова.
func (c *Controller) collectNodeTraffic(ctx context.Context, now int64) {
	if c.xray == nil {
		return
	}
	// сброс биллинг-периода если наступил день
	due, _ := c.store.NodesDueForBillingReset(now)
	for _, id := range due {
		if err := c.store.ResetNodeBillingPeriod(id, now); err == nil {
			c.store.AddEvent("node_billing", "ok", fmt.Sprintf("нода %s: новый биллинг-период, трафик сброшен", id), "{}")
		}
	}
	nodes := c.allNodes()
	changed := len(due) > 0
	for _, n := range nodes {
		upDelta, downDelta := c.xray.NodeTrafficDelta(ctx, n.ID)
		c.observeTraffic(n.ID, upDelta, downDelta)
		delta := upDelta + downDelta
		if delta > 0 {
			if crossed, err := c.store.AddNodeTrafficAndCheckLimit(n.ID, delta); err != nil {
				logf("collectNodeTraffic %s: %v", n.ID, err)
			} else if crossed {
				changed = true
			}
			// lifetime-накопитель ноды: та же дельта, отдельный учёт за всё время
			// (биллинг-период сбрасывается, lifetime — нет). Один источник дельты
			// на оба счётчика → задвоения нет.
			if err := c.store.AddTrafficDelta("node", n.ID, upDelta, downDelta); err != nil {
				logf("collectNodeTraffic lifetime %s: %v", n.ID, err)
			}
		}
	}
	// Publish once, before notifications, using the whole pool's latest counters.
	if changed {
		c.reevaluate(ctx)
	}
	for _, n := range nodes {
		c.billingAlerts(ctx, n.ID, n.Name)
	}
}

// Only reuse the existing accounting delta: a second reset loses billed bytes.
// A long upload may also be one way. Withhold the healthy verdict, never
// evacuate active users solely because a download counter did not advance.
func (c *Controller) observeTraffic(id string, up, down int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if up <= 0 || down > 0 || c.loads[id].Clients == 0 {
		delete(c.oneWay, id)
		return
	}
	if c.oneWay == nil {
		c.oneWay = make(map[string]uint8)
	}
	c.oneWay[id] = min(c.oneWay[id]+1, 3)
}

const budgetWarning = "Достигнут порог трафика хостера. Нет доступных нод. Новые соединения через ноды заблокированы; разрешённые правилами выходы через мастер сохранены. Уже открытые соединения могут расходовать трафик."

// Called only after publishing the routing policy, under the Xray rules lock.
func (c *Controller) setBudgetGuard(blocked bool) {
	if blocked == c.budgetGuard {
		return
	}
	c.budgetGuard = blocked
	c.budgetEpoch++
	c.budgetSent = false
	if blocked {
		_ = c.store.AddEvent("node_billing", "warn", budgetWarning, "{}")
	}
}

func (c *Controller) notifyBudgetGuard(ctx context.Context) {
	if c.NotifyAdmin == nil {
		return
	}
	c.xray.LockRules()
	if !c.budgetGuard || c.budgetSent {
		c.xray.UnlockRules()
		return
	}
	epoch := c.budgetEpoch
	c.budgetSent = true
	c.xray.UnlockRules()
	if err := c.NotifyAdmin(ctx, budgetWarning); err != nil {
		c.xray.LockRules()
		if c.budgetEpoch == epoch {
			c.budgetSent = false
		}
		c.xray.UnlockRules()
	}
}

func (c *Controller) billingAlerts(ctx context.Context, id, name string) {
	b, err := c.store.ReadNodeBilling(ctx, id)
	if err != nil {
		logf("billing warning %s: %v", id, err)
		return
	}
	if !b.WarningReached() {
		return
	}
	// 80 is the legacy first-alert receipt, not the configured trigger.
	level := 80
	if b.UsedBytes >= int64(b.LimitGB)<<30 {
		level = 100
	}
	// Старое значение 1 означает, что предупреждение уже было.
	if b.AlertLevel >= level || (level == 80 && b.AlertLevel == 1) {
		return
	}
	msg := fmt.Sprintf("Нода %s: израсходовано %.1f%% лимита провайдера (%d GB).", name, b.Pct(), b.LimitGB)
	if b.AlertLevel != -level {
		c.store.AddEvent("node_billing", "warn", msg, fmt.Sprintf(`{"node":%q}`, id))
	}
	// При сбое бота повторяем отправку, но не дублируем событие.
	if c.NotifyAdmin != nil && c.NotifyAdmin(ctx, msg) != nil {
		level = -level
	}
	if err := c.store.SetBillingAlert(id, b, level); err != nil {
		logf("billing alert %s: %v", id, err)
	}
}
