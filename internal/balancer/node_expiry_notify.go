package balancer

// Напоминания админу об истечении аренды нод (7/3/1 день) + уведомление об отключении.
// УРОК XKIT (expiry set/list/check): напоминания раз в сутки на окно, не спам.
// Идемпотентность через client_notifications (email="node:<id>", kind, ref).

import (
	"context"
	"fmt"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// processNodeExpiryNotifications — вызывается в enforce (раз в минуту).
// Окна: 7д (168ч), 3д (72ч), 1д (24ч) — шлём раз на окно; истечение аренды не отключает ноду.
func (c *Controller) processNodeExpiryNotifications(ctx context.Context, now int64) {
	if c.NotifyAdmin == nil {
		return // бот не настроен
	}
	nodes, err := c.store.AllNodes()
	if err != nil {
		return
	}
	for _, n := range nodes {
		if n.Expiry <= 0 || !n.Enabled {
			continue // бессрочная или уже отключена (отключение уведомит disableNode)
		}
		key := "node:" + n.ID
		hoursLeft := float64(n.Expiry-now) / secPerHour
		name := n.Name
		if name == "" {
			name = n.ID
		}
		date := time.Unix(n.Expiry, 0).UTC().Format("02.01.2006")
		for _, win := range []struct {
			h     int
			label string
		}{{168, "7 дней"}, {72, "3 дня"}, {24, "1 день"}} {
			// окно: hoursLeft в (win-1, win] — раз на окно (ref фиксирует expiry)
			if hoursLeft <= float64(win.h) && hoursLeft > float64(win.h)-1 {
				ref := fmt.Sprintf("rent_%d_%d", win.h, n.Expiry)
				if !c.store.NodeNotificationSent(key, "node_rent", ref) {
					msg := fmt.Sprintf("⏰ <b>Аренда ноды %s (%s)</b> истекает через %s (%s).\nПосле оплаты у хостера обновите дату аренды в панели или боте.", name, n.Country, win.label, date)
					if c.NotifyAdmin(ctx, msg) == nil {
						c.store.MarkNodeNotification(key, "node_rent", ref)
					}
				}
			}
		}
	}
	// мастер-сервер: та же схема 7/3/1 (settings master_expiry — единый источник,
	// пишет веб-панель и бот; напоминание здесь — раз на окно).
	if raw := c.store.GetSetting("master_expiry", ""); raw != "" {
		var exp int64
		fmt.Sscanf(raw, "%d", &exp)
		if exp > 0 {
			hoursLeft := float64(exp-now) / secPerHour
			date := time.Unix(exp, 0).UTC().Format("02.01.2006")
			for _, win := range []struct {
				h     int
				label string
			}{{168, "7 дней"}, {72, "3 дня"}, {24, "1 день"}} {
				if hoursLeft <= float64(win.h) && hoursLeft > float64(win.h)-1 {
					ref := fmt.Sprintf("rent_%d_%d", win.h, exp)
					if !c.store.NodeNotificationSent("master", "master_rent", ref) {
						msg := fmt.Sprintf("⏰ <b>Аренда МАСТЕРА</b> истекает через %s (%s).\nПродлите у хостера — иначе остановится вся панель.", win.label, date)
						if c.NotifyAdmin(ctx, msg) == nil {
							c.store.MarkNodeNotification("master", "master_rent", ref)
						}
					}
				}
			}
		}
	}
}

// notifyNodeDisabled — уведомление админу при отключении ноды (аренда/ручное).
func (c *Controller) notifyNodeDisabled(ctx context.Context, n store.Node, reason string, moved int) {
	if c.NotifyAdmin == nil {
		return
	}
	key := "node:" + n.ID
	ref := "disabled_" + reason
	if c.store.NodeNotificationSent(key, "node_disabled", ref) {
		return
	}
	msg := fmt.Sprintf("🔴 <b>Нода %s (%s) отключена</b>: %s.\nКлиентов переведено на другие ноды: %d.", n.Name, n.Country, reason, moved)
	if c.NotifyAdmin(ctx, msg) == nil {
		c.store.MarkNodeNotification(key, "node_disabled", ref)
	}
}
