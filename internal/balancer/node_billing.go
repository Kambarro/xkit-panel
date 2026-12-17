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
	for _, n := range nodes {
		var upDelta, downDelta int64
		for _, dir := range []string{"uplink", "downlink"} {
			pattern := fmt.Sprintf("outbound>>>%s>>>traffic>>>%s", n.ID, dir)
			stats, err := c.xray.QueryStats(ctx, pattern, true) // reset=true → дельта
			if err != nil {
				continue // счётчик может отсутствовать (нода не использовалась)
			}
			for _, st := range stats {
				if dir == "uplink" {
					upDelta += st.GetValue()
				} else {
					downDelta += st.GetValue()
				}
			}
		}
		delta := upDelta + downDelta
		if delta > 0 {
			if err := c.store.AddNodeTraffic(n.ID, delta); err != nil {
				logf("collectNodeTraffic %s: %v", n.ID, err)
			}
			// lifetime-накопитель ноды: та же дельта, отдельный учёт за всё время
			// (биллинг-период сбрасывается, lifetime — нет). Один источник дельты
			// на оба счётчика → задвоения нет.
			if err := c.store.AddTrafficDelta("node", n.ID, upDelta, downDelta); err != nil {
				logf("collectNodeTraffic lifetime %s: %v", n.ID, err)
			}
		}
		c.billingAlerts(ctx, n.ID, n.Name)
	}
}

func (c *Controller) billingAlerts(ctx context.Context, id, name string) {
	b := c.store.GetNodeBilling(id)
	if b.Pct() < 80 {
		return
	}
	level := 80
	if b.Pct() >= 100 {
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
