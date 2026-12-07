package bot

// Устройства (HWID) в боте: админ — список/лимит/отвязка; клиент — самообслуживание
// (отвязка своего устройства не чаще раза в сутки). Данные — client_devices,
// лимит — clients.hwid_limit (тот же источник, что веб-панель и подписка).

import (
	"context"
	"fmt"
	"strings"
	"time"

)

// deviceLine — человекочитаемая строка устройства.
func deviceLine(i int, hwid, platform, model string, lastSeen int64) string {
	name := platform
	if model != "" {
		if name != "" {
			name += " "
		}
		name += model
	}
	if name == "" {
		name = "устройство"
	}
	ago := ""
	if lastSeen > 0 {
		d := time.Since(time.Unix(lastSeen, 0))
		switch {
		case d < time.Hour:
			ago = fmt.Sprintf(" · %d мин назад", int(d.Minutes())+1)
		case d < 24*time.Hour:
			ago = fmt.Sprintf(" · %d ч назад", int(d.Hours()))
		default:
			ago = fmt.Sprintf(" · %d дн назад", int(d.Hours()/24))
		}
	}
	short := hwid
	if len(short) > 10 {
		short = short[:10] + "…"
	}
	return fmt.Sprintf("%d. %s (%s)%s", i+1, name, short, ago)
}

// adminDevices — список устройств клиента c отвязкой и лимитом (админ).
func (b *Bot) adminDevices(ctx context.Context, chat int64, email string) {
	devs, err := b.store.Devices(email)
	if err != nil {
		b.sendMessage(ctx, chat, "⚠️ Ошибка чтения устройств: "+esc(err.Error()), "")
		return
	}
	limit := b.store.ClientHWIDLimit(email)
	limStr := "∞"
	if limit > 0 {
		limStr = fmt.Sprintf("%d", limit)
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("📱 <b>Устройства %s</b>\n%d из %s\n\n", esc(email), len(devs), limStr))
	hwids := make([]string, 0, len(devs))
	var rows [][][2]string
	for i, d := range devs {
		sb.WriteString(esc(deviceLine(i, d.HWID, d.Platform, d.Model, d.LastSeen)) + "\n")
		hwids = append(hwids, d.HWID)
		rows = append(rows, [][2]string{{fmt.Sprintf("❌ Отвязать %d", i+1), fmt.Sprintf("dv:%d", i)}})
	}
	if len(devs) == 0 {
		sb.WriteString("Устройств пока нет (клиент ещё не запрашивал подписку с HWID).")
	}
	b.mu.Lock()
	b.states[chat] = &addState{Step: "devlist", Email: email, Devices: hwids}
	b.mu.Unlock()
	rows = append(rows, [][2]string{{"📱 Лимит устройств", "hl:" + email}})
	rows = append(rows, [][2]string{{"⬅️ Карточка", "u:" + email}})
	b.sendMessage(ctx, chat, sb.String(), kb(rows))
}

// adminDeviceUnlink — отвязать устройство по индексу из состояния (dv:<i>).
func (b *Bot) adminDeviceUnlink(ctx context.Context, chat int64, idx string) {
	b.mu.Lock()
	st := b.states[chat]
	b.mu.Unlock()
	if st == nil || st.Step != "devlist" {
		b.sendMessage(ctx, chat, "Список устарел — откройте «Устройства» в карточке заново.", "")
		return
	}
	i := atoiSafe(idx)
	if i < 0 || i >= len(st.Devices) {
		b.sendMessage(ctx, chat, "Устройство не найдено — обновите список.", "")
		return
	}
	if err := b.store.RemoveDevice(st.Email, st.Devices[i]); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Ошибка отвязки: "+esc(err.Error()), "")
		return
	}
	b.store.AddEvent("device_unlink", "ok", fmt.Sprintf("админ отвязал устройство %s у %s", st.Devices[i], st.Email), "{}")
	b.adminDevices(ctx, chat, st.Email)
}

// adminHWIDMenu — выбор лимита устройств (hl:<email>).
func (b *Bot) adminHWIDMenu(ctx context.Context, chat int64, email string) {
	limit := b.store.ClientHWIDLimit(email)
	b.sendMessage(ctx, chat, fmt.Sprintf("📱 <b>Лимит устройств</b> для %s\nСейчас: %d (0 = безлимит)\n\nВыберите:", esc(email), limit),
		kb([][][2]string{
			{{"1", "hls:" + email + ":1"}, {"2", "hls:" + email + ":2"}, {"3", "hls:" + email + ":3"}},
			{{"5", "hls:" + email + ":5"}, {"♾ Безлимит", "hls:" + email + ":0"}},
			{{"⬅️ Устройства", "dv:list"}},
		}))
}

// adminHWIDSet — установить лимит (hls:<email>:<n>).
func (b *Bot) adminHWIDSet(ctx context.Context, chat int64, rest string) {
	email, val := splitCallback(rest)
	n := atoiSafe(val)
	if n < 0 {
		n = 0
	}
	if err := b.store.SetClientHWIDLimit(email, n); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Ошибка записи: "+esc(err.Error()), "")
		return
	}
	b.store.AddEvent("hwid_limit", "ok", fmt.Sprintf("лимит устройств %s → %d (бот)", email, n), "{}")
	b.adminHWIDMenu(ctx, chat, email)
}

// clientDevices — клиент: свои устройства + отвязка (раз в сутки).
func (b *Bot) clientDevices(ctx context.Context, chat int64) {
	email, _, _, ok := b.clientByChat(chat)
	if !ok {
		b.sendMessage(ctx, chat, "Подписка не найдена.", "")
		return
	}
	devs, err := b.store.Devices(email)
	if err != nil {
		b.sendMessage(ctx, chat, "⚠️ Ошибка чтения устройств.", clientMenuKB())
		return
	}
	limit := b.store.ClientHWIDLimit(email)
	limStr := "∞"
	if limit > 0 {
		limStr = fmt.Sprintf("%d", limit)
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("📱 <b>Мои устройства</b>\n%d из %s\n\n", len(devs), limStr))
	hwids := make([]string, 0, len(devs))
	var rows [][][2]string
	for i, d := range devs {
		sb.WriteString(esc(deviceLine(i, d.HWID, d.Platform, d.Model, d.LastSeen)) + "\n")
		hwids = append(hwids, d.HWID)
		rows = append(rows, [][2]string{{fmt.Sprintf("❌ Удалить %d", i+1), fmt.Sprintf("cl:dv:%d", i)}})
	}
	if len(devs) == 0 {
		sb.WriteString("Устройств пока нет — подключите приложение и обновите подписку.")
	} else {
		sb.WriteString("\nУдалить устройство можно раз в сутки.")
	}
	b.mu.Lock()
	b.states[chat] = &addState{Step: "clientdev", Email: email, Devices: hwids}
	b.mu.Unlock()
	rows = append(rows, [][2]string{{"⬅️ Меню", "cl:menu"}})
	b.sendMessage(ctx, chat, sb.String(), kb(rows))
}

// clientUnlinkDevice — клиент удаляет своё устройство (cl:dv:<i>), раз в сутки.
func (b *Bot) clientUnlinkDevice(ctx context.Context, chat int64, idx string) {
	email, _, _, ok := b.clientByChat(chat)
	if !ok {
		return
	}
	b.mu.Lock()
	st := b.states[chat]
	b.mu.Unlock()
	if st == nil || st.Step != "clientdev" || st.Email != email {
		b.sendMessage(ctx, chat, "Список устарел — откройте «📱 Устройства» заново.", clientMenuKB())
		return
	}
	i := atoiSafe(idx)
	if i < 0 || i >= len(st.Devices) {
		b.sendMessage(ctx, chat, "Устройство не найдено — обновите список.", clientMenuKB())
		return
	}
	// лимит: одно удаление в сутки (UTC)
	today := time.Now().UTC().Format("2006-01-02")
	if b.store.NotificationSent(email, "dev_unlink_day", today) {
		b.sendMessage(ctx, chat, "⏳ Сегодня устройство уже удаляли. Следующая попытка — завтра.", clientMenuKB())
		return
	}
	if err := b.store.RemoveDevice(email, st.Devices[i]); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Не удалось удалить устройство.", clientMenuKB())
		return
	}
	b.store.MarkNotification(email, "dev_unlink_day", today)
	b.store.AddEvent("device_unlink", "ok", fmt.Sprintf("клиент %s удалил своё устройство", email), "{}")
	b.sendMessage(ctx, chat, "✅ Устройство удалено. Следующее удаление — завтра.", "")
	b.clientDevices(ctx, chat)
}