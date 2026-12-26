package balancer

import (
	"cmp"
	"context"
	"fmt"
	"html"
	"time"

	"github.com/kambarro/xkit-panel/internal/util"
)

// Keep existing expiry/threshold receipt keys across upgrades.
func (c *Controller) processNotifications(ctx context.Context, now int64) {
	if c.NotifyClient == nil {
		return
	}
	bs, err := c.store.BalancerSettingsCheckedContext(ctx)
	if err != nil {
		return
	}
	rows, err := c.store.DB().QueryContext(ctx, `SELECT c.email,c.name,c.expiry,c.quota_bytes,c.used_bytes,c.tg_chat_id,c.enabled,c.updated_at,
		coalesce(p.sent_at,0),EXISTS(SELECT 1 FROM client_notifications WHERE email=c.email AND kind='quota')
		FROM clients c LEFT JOIN client_notifications p ON p.email=c.email AND p.kind='disable_pending' AND p.ref=''
		WHERE (c.enabled=1 AND c.tg_chat_id>0 AND (c.quota_bytes>0 OR c.expiry BETWEEN ? AND ?)) OR p.email IS NOT NULL`, now+1, now+72*secPerHour)
	if err != nil {
		return
	}
	defer rows.Close()
	type client struct {
		email, name                                 string
		expiry, quota, used, chat, updated, pending int64
		enabled, warned                             bool
	}
	var clients []client
	for rows.Next() {
		var x client
		if err := rows.Scan(&x.email, &x.name, &x.expiry, &x.quota, &x.used, &x.chat, &x.enabled, &x.updated, &x.pending, &x.warned); err != nil {
			logf("notification: %v", err)
			return
		}
		clients = append(clients, x)
	}
	if rows.Err() != nil {
		return
	}
	rows.Close()
	for _, x := range clients {
		if ctx.Err() != nil {
			return
		}
		// Sending the previous message may have taken long enough for an unlink or renewal.
		current := func() bool {
			var ok bool
			err := c.store.DB().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM clients
    WHERE email=? AND tg_chat_id=? AND enabled=? AND updated_at=? AND expiry=?
    AND quota_bytes=? AND used_bytes=? AND name=?)`, x.email, x.chat, x.enabled, x.updated, x.expiry, x.quota, x.used, x.name).Scan(&ok)
			return err == nil && ok
		}
		name := html.EscapeString(cmp.Or(x.name, x.email))
		if x.pending != 0 {
			// Renewal, unlinking or manual edits invalidate the pending notice.
			if !x.enabled && x.chat > 0 && x.updated == x.pending {
				var msg string
				switch {
				case x.expiry > 0 && x.expiry < now:
					msg = "срок подписки истёк. Продлите её для восстановления доступа."
				case x.quota > 0 && x.used >= x.quota:
					msg = "квота трафика исчерпана. Для восстановления доступа обратитесь к администратору."
				}
				if msg != "" && (!current() || c.NotifyClient(ctx, x.chat, fmt.Sprintf("🔴 <b>%s</b>, %s", name, msg)) != nil) {
					continue
				}
			}
			c.store.ExecLogged(`DELETE FROM client_notifications WHERE email=? AND kind='disable_pending' AND sent_at=?`, x.email, x.pending)
		}
		if !x.enabled || x.chat <= 0 {
			continue
		}
		notify := func(kind, ref, msg string) {
			if c.store.NotificationSent(x.email, kind, ref) || !current() {
				return
			}
			if c.NotifyClient(ctx, x.chat, msg) == nil {
				if err := c.store.MarkNotification(x.email, kind, ref); err != nil {
					logf("mark %s: %v", kind, err)
				}
			}
		}
		if x.expiry > now {
			if win := reminderWindow(x.expiry-now, 24, 48, 72); win > 0 {
				date := time.Unix(x.expiry, 0).UTC().Format("02.01.2006 15:04 UTC")
				notify("expiry", fmt.Sprintf("expiry_%d_%d", win, x.expiry), fmt.Sprintf("⏳ <b>%s</b>, срок подписки истекает %s. Продлите заранее, чтобы не потерять доступ.", name, date))
			}
		}
		pct := int64(bs.AlertPct)
		threshold := (x.quota/100)*pct + ((x.quota%100)*pct+99)/100
		if x.quota > 0 && x.used >= threshold {
			notify("quota", fmt.Sprintf("quota%d_%d", pct, x.quota), fmt.Sprintf("📊 <b>%s</b>, использовано %.0f%% трафика (%s из %s).", name, float64(x.used)*100/float64(x.quota), humanBytes(x.used), humanBytes(x.quota)))
		} else if x.warned {
			c.store.ExecLogged(`DELETE FROM client_notifications WHERE email=? AND kind='quota'`, x.email)
		}
	}
}

func humanBytes(n int64) string { return util.HumanBytes(n) }
