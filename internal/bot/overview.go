package bot

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

const overviewUnknown = "неизвестно"

// Only the admin's own chat may receive the server snapshot.
func (b *Bot) overview(ctx context.Context, chat int64, detailed bool) {
	if chat <= 0 || chat != b.adminID {
		return
	}
	now := time.Now().UTC()
	nodes, err := b.store.AllNodesFullContext(ctx)
	var msg strings.Builder
	nodeStatus := "Ноды: " + overviewUnknown
	if err == nil {
		nodeStatus = b.overviewNodes(&msg, now, nodes)
	}
	var verified int64
	var doctor string
	if b.overviewHealth != nil {
		verified, doctor = b.overviewHealth()
	}
	backup := overviewUnknown
	if verified > 0 && verified <= now.Unix() {
		backup = time.Unix(verified, 0).UTC().Format("02.01.06 15:04 UTC")
	}
	rent := overviewUnknown
	urgent := false
	if raw, e := b.store.GetSettingChecked("master_expiry", "0"); e == nil {
		if expiry, e := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); e == nil && expiry >= 0 && expiry <= 253402300799 {
			urgent = expiry > 0 && expiry <= now.Add(7*24*time.Hour).Unix()
			rent = rentalLabel(now, expiry, "02.01.06")
		}
	}
	master := fmt.Sprintf("Мастер: %s · аренда %s", overviewLabel(b.domain, 64), rent)
	if urgent {
		fmt.Fprintf(&msg, "⚠️ %s\n", master)
	}
	fmt.Fprintf(&msg, "Доктор: %s\n", overviewLabel(doctor, 160))
	if !urgent {
		msg.WriteString(master + "\n")
	}
	msg.WriteString(nodeStatus + "\n")
	clients := overviewUnknown
	var enabled int
	if b.store.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM clients WHERE enabled=1`).Scan(&enabled) == nil {
		clients = strconv.Itoa(enabled)
	}
	online := overviewUnknown
	var m store.MetricSample
	if samples, e := b.store.MetricsSince(now.Unix() - 15); e == nil {
		for _, sample := range samples {
			if sample.Ts <= now.Unix() {
				m = sample
			}
		}
		// DefaultSampler also writes zero if the Xray query failed.
		if m.Online > 0 {
			online = strconv.Itoa(m.Online)
		}
	}
	fmt.Fprintf(&msg, "👥 Включено: %s · онлайн: %s\nПроверенная копия: %s", clients, online, backup)
	if !detailed {
		b.sendMessage(ctx, chat, msg.String(), mainMenu())
		return
	}
	b.overviewResources(&msg, now, m)
	b.overviewTraffic(ctx, &msg)
	if err == nil {
		b.overviewAssignments(ctx, &msg, now, nodes)
	}
	b.sendMessage(ctx, chat, msg.String(), kb([][][2]string{
		{{"Ноды", "m:nodes"}, {"Пользователи", "m:users"}},
		{{"Аренда", "nx:list"}, {"Доктор", "m:doctor"}},
		{{"Обновить", "m:status"}, {"Меню", "m:main"}},
	}))
}

func overviewLabel(s string, limit int) string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return overviewUnknown
	}
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit]) + "…"
	}
	return esc(s)
}

func (b *Bot) overviewNodes(msg *strings.Builder, now time.Time, nodes []store.Node) string {
	dueBy := now.Add(7 * 24 * time.Hour).Unix()
	var enabled, alive, down, limited, degraded, due int
	for _, n := range nodes {
		if !n.Enabled {
			continue
		}
		enabled++
		if n.Expiry > 0 && n.Expiry <= dueBy {
			due++
		}
		switch {
		case n.Billing.Limited():
			limited++
		case n.Health == "alive":
			alive++
		case n.Health == "down":
			down++
		case n.Health == "degraded":
			degraded++
		}
	}
	nodeStatus := fmt.Sprintf("Ноды: %d из %d в норме", alive, enabled)
	if enabled == 0 {
		nodeStatus = "Ноды не используются"
	} else if b.store.EffectiveRoutingMode(true) == "solo" {
		nodeStatus += " · выход через мастер"
	} else if down+limited == enabled {
		msg.WriteString("🔴 <b>Все ноды недоступны</b> · резерва нет\n")
	}
	if down+limited+degraded > 0 && down != enabled {
		fmt.Fprintf(msg, "⚠️ Недоступно: %d · лимит: %d · нестабильно: %d\n", down, limited, degraded)
	}
	if unknown := enabled - alive - down - limited - degraded; unknown > 0 {
		nodeStatus += fmt.Sprintf(" · неизвестно: %d", unknown)
	}
	if due > 0 {
		fmt.Fprintf(msg, "⚠️ Ноды: аренда истекла или осталось до 7 дней — %d\n", due)
	}
	return nodeStatus
}

func (b *Bot) overviewResources(msg *strings.Builder, now time.Time, m store.MetricSample) {
	cpu, ram, disk, rate := overviewUnknown, overviewUnknown, overviewUnknown, overviewUnknown
	if m.Ts != 0 && m.CPUPct >= 0 && m.CPUPct <= 100 {
		cpu = fmt.Sprintf("%.0f%%", m.CPUPct)
	}
	if m.RAMTotal > 0 {
		ram = fmt.Sprintf("%d/%d МБ", m.RAMMB, m.RAMTotal)
	}
	if m.DiskUsedGB != nil && m.DiskTotalGB != nil && *m.DiskTotalGB > 0 {
		disk = fmt.Sprintf("%.1f/%.1f ГБ", *m.DiskUsedGB, *m.DiskTotalGB)
	}
	if p, e := b.store.LatestNetworkSample(now.Unix()); e == nil && p != nil && p.Seconds > 0 {
		rate = fmt.Sprintf("↓ %s/с · ↑ %s/с", humanBytes(int64(p.Rx)), humanBytes(int64(p.Tx)))
	}
	fmt.Fprintf(msg, "\n\n<b>Мастер</b>\nCPU: %s · RAM: %s\nДиск: %s\nСкорость: %s", cpu, ram, disk, rate)
}

func (b *Bot) overviewTraffic(ctx context.Context, msg *strings.Builder) {
	day, week, month, active := overviewUnknown, overviewUnknown, overviewUnknown, overviewUnknown
	if periods, err := b.store.AllTrafficPeriodsContext(ctx, "client"); err == nil && len(periods) > 0 {
		var sum store.TrafficPeriods
		var count int
		for _, p := range periods {
			sum.Today += p.Today
			sum.Week += p.Week
			sum.Month += p.Month
			if p.Today > 0 {
				count++
			}
		}
		// Empty hourly buckets are omitted; inactivity and a missing sample look alike.
		if sum.Today > 0 {
			day, active = humanBytes(sum.Today), strconv.Itoa(count)
		}
		if sum.Week > 0 {
			week = humanBytes(sum.Week)
		}
		if sum.Month > 0 {
			month = humanBytes(sum.Month)
		}
	}
	fmt.Fprintf(msg, "\n\n<b>Трафик пользователей</b>\n24 ч: %s · 7 д: %s · 30 д: %s\nС трафиком за 24 ч: %s", day, week, month, active)
}

func (b *Bot) overviewAssignments(ctx context.Context, msg *strings.Builder, now time.Time, nodes []store.Node) {
	nodes = slices.DeleteFunc(nodes, func(n store.Node) bool { return !n.Enabled })
	if len(nodes) == 0 {
		return
	}
	assignments, err := b.store.CurrentAssignmentsContext(ctx)
	counts := make(map[string]int)
	for _, a := range assignments {
		if a.Enabled && !a.Variant {
			counts[a.NodeID]++
		}
	}
	slices.SortStableFunc(nodes, func(a, b store.Node) int {
		if a.Expiry == 0 || b.Expiry == 0 {
			return cmp.Compare(b.Expiry, a.Expiry)
		}
		return cmp.Compare(a.Expiry, b.Expiry)
	})
	msg.WriteString("\n\n<b>Назначения и аренда нод</b>")
	for i, n := range nodes {
		if i == 10 {
			fmt.Fprintf(msg, "\nЕщё нод: %d → Ноды", len(nodes)-i)
			break
		}
		count := overviewUnknown
		if err == nil {
			count = strconv.Itoa(counts[n.ID])
		}
		fmt.Fprintf(msg, "\n%s: %s · %s", overviewLabel(cmp.Or(n.Name, n.ID), 32), count, rentalLabel(now, n.Expiry, "02.01.06"))
	}
}
