package balancer

import (
	"context"
	"strconv"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// The enforce loop is the only sender. A persisted receipt also covers panel restarts.
func (c *Controller) notifyIncident(ctx context.Context, kind string, failed bool, message string) {
	const key = "master"
	if c.store.NodeNotificationSent(key, kind, "active") {
		if !failed {
			c.store.ExecLogged(`DELETE FROM node_notifications WHERE node_key=? AND kind=? AND ref='active'`, key, kind)
		}
		return
	}
	if failed {
		c.sendIncident(ctx, kind, "active", message)
	}
}

func (c *Controller) sendIncident(ctx context.Context, kind, ref, message string) {
	settings, err := c.store.BalancerSettingsCheckedContext(ctx)
	if err != nil || !c.shouldNotify(kind, time.Duration(settings.NotifyCooldownMin)*time.Minute) {
		return
	}
	if c.NotifyAdmin(ctx, message) == nil {
		c.markNodeNotice("master", kind, ref)
	}
}

func (c *Controller) notifyPool(ctx context.Context, nodes []store.Node) {
	mode, err := c.store.GetSettingChecked("routing_mode", "")
	if err != nil {
		return
	}
	in := routingInputs{nodes: nodes, mode: mode}
	recovered := mode == "solo"
	allDown := true
	for _, n := range nodes {
		if !n.Enabled {
			continue
		}
		in.hasNodes = true
		allDown = allDown && n.Health == "down"
		if !n.Billing.Limited() && n.Health == "alive" {
			recovered = true
			break
		}
	}
	// Provider exhaustion (including a mixed pool) already has its own budget alert.
	// Unknown or degraded alone is neither an outage nor a confirmed recovery.
	if !in.hasNodes || recovered {
		c.notifyIncident(ctx, "vpn_down", false, "")
	} else if allDown && !in.budgetBlocked() {
		c.notifyIncident(ctx, "vpn_down", true, "🔴 VPN: все включённые ноды недоступны, резерва нет. Проверьте ноды и Доктор. Связь по SSH может сохраняться.")
	}
}

// Read only recent, actionable outcomes. Raw diagnostics may contain secrets.
func (c *Controller) notifyMasterFailures(ctx context.Context, now int64) {
	c.notifyMasterFailure(ctx, now, "xray_error", "xray_restart", "xray_watch", "🔴 Сбой запуска Xray или связи с ядром. Проверьте текущее состояние в Докторе.")
	c.notifyMasterFailure(ctx, now, "backup_error", "backup", "backup", "⚠️ Не удалось создать резервную копию. Проверьте журнал и последнюю проверенную копию.")
}

func (c *Controller) notifyMasterFailure(ctx context.Context, now int64, kind, source, alternate, message string) {
	var failure int64
	var receipt string
	var recovered bool
	// Two hours cover both the hourly backup retry and the longest enforce interval.
	// ref identifies the delivered error. Legacy 'active' receipts only have sent_at.
	err := c.store.DB().QueryRowContext(ctx, `WITH latest AS (
  SELECT coalesce((SELECT CASE WHEN severity='error' THEN id ELSE 0 END FROM events
    WHERE ts BETWEEN ?1 AND ?2 AND kind IN (?3,?4) AND severity IN ('ok','error')
    ORDER BY ts DESC,id DESC LIMIT 1),0) AS failure
)
SELECT latest.failure, coalesce(n.ref,''), EXISTS (
  SELECT 1 FROM events ok WHERE ok.kind IN (?3,?4) AND ok.severity='ok'
    AND ok.ts BETWEEN coalesce(prev.ts,n.sent_at) AND ?2
    AND (n.ref='active' OR ok.ts > coalesce(prev.ts,n.sent_at) OR ok.id > prev.id)
)
FROM latest LEFT JOIN node_notifications n ON n.node_key='master' AND n.kind=?5
LEFT JOIN events prev ON prev.id=CAST(n.ref AS INTEGER)`, now-2*secPerHour, now, source, alternate, kind).Scan(&failure, &receipt, &recovered)
	if err != nil {
		return
	}
	if receipt != "" {
		if failure != 0 && !recovered {
			return
		}
		if _, err := c.store.DB().ExecContext(ctx, `DELETE FROM node_notifications WHERE node_key='master' AND kind=? AND ref=?`, kind, receipt); err != nil {
			return
		}
	}
	if failure != 0 {
		c.sendIncident(ctx, kind, strconv.FormatInt(failure, 10), message)
	}
}
