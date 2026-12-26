package balancer

import (
	"cmp"
	"context"
	"fmt"
	"html"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// A restart can skip the exact threshold. Only the nearest remaining window matters.
func reminderWindow(seconds int64, hours ...int) int {
	for _, h := range hours {
		if seconds <= int64(h)*secPerHour {
			return h
		}
	}
	return -1
}

func (c *Controller) processNodeExpiryNotifications(ctx context.Context, now int64) {
	if c.NotifyAdmin != nil {
		c.rentReminder(ctx, "master", "master_rent", "мастера", c.store.MasterExpiry(), now)
	}
	nodes, err := c.store.AllNodesFullContext(ctx)
	if err != nil {
		return
	}
	if c.NotifyAdmin != nil {
		c.notifyPool(ctx, nodes)
	}
	for _, n := range nodes {
		if !n.Enabled || n.Expiry <= 0 {
			continue
		}
		key := "node:" + n.ID
		name := fmt.Sprintf("ноды %s (%s)", cmp.Or(n.Name, n.ID), n.Country)
		if n.Expiry < now {
			ref := fmt.Sprint(n.Expiry)
			if !c.store.NodeNotificationSent(key, "rent_event", ref) {
				if c.store.AddEvent("node_expiry", "warn", "Истёк срок аренды "+name+" — продлите или отключите вручную", fmt.Sprintf(`{"node":%q}`, n.ID)) == nil {
					c.markNodeNotice(key, "rent_event", ref)
				}
			}
		}
		if c.NotifyAdmin != nil {
			c.rentReminder(ctx, key, "node_rent", name, n.Expiry, now)
		}
	}
}

func (c *Controller) markNodeNotice(key, kind, ref string) {
	if err := c.store.MarkNodeNotification(key, kind, ref); err != nil {
		logf("mark %s: %v", kind, err)
	}
}

func (c *Controller) rentReminder(ctx context.Context, key, kind, name string, expiry, now int64) {
	if expiry <= 0 {
		return
	}
	win := reminderWindow(expiry-now, 0, 24, 72, 168)
	if win < 0 {
		return
	}
	ref := fmt.Sprintf("rent_%d_%d", win, expiry)
	if c.store.NodeNotificationSent(key, kind, ref) {
		return
	}
	date := time.Unix(expiry, 0).UTC().Format("02.01.2006 15:04 UTC")
	status := "истекает"
	if win == 0 {
		status = "истекла"
	}
	msg := fmt.Sprintf("⏰ Аренда <b>%s</b> %s %s. После оплаты у хостера обновите срок аренды.", html.EscapeString(name), status, date)
	if c.NotifyAdmin(ctx, msg) == nil {
		c.markNodeNotice(key, kind, ref)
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
