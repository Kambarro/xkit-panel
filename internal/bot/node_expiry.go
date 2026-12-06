package bot

// Редактирование сроков аренды нод из бота. ЕДИНЫЙ ИСТОЧНИК ПРАВДЫ —
// таблица nodes.expiry (тот же, что пишет веб-панель через /api/nodes/settings).
// Бот не хранит копий: читает и обновляет ту же строку + пишет событие
// node_settings, как API. Логика продления общая: от max(now, expiry).

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// nodeExpiryList — список нод с датами аренды, каждая кнопкой (callback nx:<id>).
// Первой строкой — мастер (settings master_expiry, тот же приём, что у нод).
func (b *Bot) nodeExpiryList(ctx context.Context, chat int64) {
	now := time.Now().Unix()
	var kbdRows [][][2]string
	// мастер
	mexp := masterExpiry(b.store.GetSetting("master_expiry", ""))
	rent := "бессрочно"
	if mexp > 0 {
		days := (mexp - now) / 86400
		if days < 0 {
			rent = "⚠️ истекла " + time.Unix(mexp, 0).Format("02.01.06")
		} else {
			rent = fmt.Sprintf("до %s (%d дн.)", time.Unix(mexp, 0).Format("02.01.06"), days)
		}
	}
	kbdRows = append(kbdRows, [][2]string{{"🖥 Мастер · " + rent, "mx:master"}})

	rows, err := b.store.DB().Query(`SELECT id,name,country,COALESCE(expiry,0) FROM nodes WHERE enabled=1 ORDER BY country,priority`)
	if err != nil {
		b.sendMessage(ctx, chat, "Ошибка чтения нод: "+esc(err.Error()), mainMenu())
		return
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var id, name, country string
		var exp int64
		if rows.Scan(&id, &name, &country, &exp) != nil {
			continue
		}
		rent := "бессрочно"
		if exp > 0 {
			days := (exp - now) / 86400
			if days < 0 {
				rent = "⚠️ истекла " + time.Unix(exp, 0).Format("02.01.06")
			} else {
				rent = fmt.Sprintf("до %s (%d дн.)", time.Unix(exp, 0).Format("02.01.06"), days)
			}
		}
		label := fmt.Sprintf("🖥 %s [%s] · %s", name, country, rent)
		if len([]rune(label)) > 60 {
			label = string([]rune(label)[:57]) + "…"
		}
		kbdRows = append(kbdRows, [][2]string{{label, "nx:" + id}})
		n++
	}
	kbdRows = append(kbdRows, [][2]string{{"🏠 Меню", "m:main"}})
	_ = n
	b.sendMessage(ctx, chat, "📅 <b>Сроки аренды</b>\n\nНажмите строку, чтобы изменить срок:", kb(kbdRows))
}

// nodeExpiryCard — карточка аренды ноды: текущий срок + кнопки продления.
func (b *Bot) nodeExpiryCard(ctx context.Context, chat int64, id string) {
	var name, country string
	var exp int64
	if err := b.store.DB().QueryRow(`SELECT name,country,COALESCE(expiry,0) FROM nodes WHERE id=?`, id).Scan(&name, &country, &exp); err != nil {
		b.sendMessage(ctx, chat, "Нода не найдена.", mainMenu())
		return
	}
	now := time.Now().Unix()
	cur := "бессрочно"
	if exp > 0 {
		days := (exp - now) / 86400
		if days < 0 {
			cur = "⚠️ истекла " + time.Unix(exp, 0).Format("02.01.2006")
		} else {
			cur = fmt.Sprintf("%s (осталось %d дн.)", time.Unix(exp, 0).Format("02.01.2006"), days)
		}
	}
	msg := fmt.Sprintf("📅 <b>%s</b> [%s]\n\nАренда: %s", esc(name), esc(country), cur)
	b.sendMessage(ctx, chat, msg, kb([][][2]string{
		{{"✏️ Ввести число дней", "ni:" + id}},
		{{"♾ Бессрочно", "ne:" + id + ":0"}},
		{{"⬅️ К списку", "nx:list"}},
	}))
}

// nodeExpirySet — установить/продлить срок. Единственный источник правды:
// UPDATE nodes.expiry (та же строка, что у веб-панели), + событие node_settings.
func (b *Bot) nodeExpirySet(ctx context.Context, chat int64, id, days string) {
	var name string
	var cur int64
	if err := b.store.DB().QueryRow(`SELECT name,COALESCE(expiry,0) FROM nodes WHERE id=?`, id).Scan(&name, &cur); err != nil {
		b.sendMessage(ctx, chat, "Нода не найдена.", mainMenu())
		return
	}
	n := atoiSafe(days)
	var exp int64
	if n > 0 {
		base := time.Now()
		if cur > base.Unix() {
			base = time.Unix(cur, 0)
		}
		exp = base.AddDate(0, 0, n).Unix()
	}
	if _, err := b.store.DB().Exec(`UPDATE nodes SET expiry=?, updated_at=strftime('%s','now') WHERE id=?`, exp, id); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Ошибка записи: "+esc(err.Error()), "")
		return
	}
	label := fmt.Sprintf("+%d дней", n)
	if n == 0 {
		label = "бессрочно"
	}
	when := "бессрочно"
	if exp > 0 {
		when = time.Unix(exp, 0).Format("02.01.2006")
	}
	b.store.AddEvent("node_settings", "ok", fmt.Sprintf("бот: аренда ноды %s → %s (%s)", name, when, label), "{}")
	b.sendMessage(ctx, chat, fmt.Sprintf("✅ <b>%s</b>: аренда обновлена — %s", esc(name), when), "")
	b.nodeExpiryCard(ctx, chat, id)
}

// --- ввод числа дней для аренды (нода/мастер) ---

// beginRentInput — переводит чат в режим ввода числа дней.
func (b *Bot) beginRentInput(ctx context.Context, chat int64, target string) {
	b.mu.Lock()
	b.states[chat] = &addState{Step: "rent_days", RentTarget: target}
	b.mu.Unlock()
	what := "мастера"
	if strings.HasPrefix(target, "node:") {
		what = "ноды"
	}
	b.sendMessage(ctx, chat, fmt.Sprintf("✏️ Введите число дней аренды %s (1–3650).\nНапример: 5, 14, 60.\n\nОтмена — /menu.", what), "")
}

// applyRentDays — применяет введённое число дней к цели из состояния.
func (b *Bot) applyRentDays(ctx context.Context, chat int64, text string) {
	b.mu.Lock()
	st := b.states[chat]
	b.mu.Unlock()
	if st == nil || st.Step != "rent_days" {
		return
	}
	days := atoiSafe(strings.TrimSpace(text))
	if days < 1 || days > 3650 {
		b.sendMessage(ctx, chat, "⚠️ Введите целое число от 1 до 3650.", "")
		return
	}
	b.mu.Lock()
	delete(b.states, chat)
	b.mu.Unlock()
	if target := st.RentTarget; strings.HasPrefix(target, "node:") {
		b.nodeExpirySet(ctx, chat, strings.TrimPrefix(target, "node:"), strconv.Itoa(days))
	} else {
		b.masterExpirySet(ctx, chat, strconv.Itoa(days))
	}
}
func (b *Bot) nodeExpiryCardOrList(ctx context.Context, chat int64, arg string) {
	if arg == "list" || arg == "" {
		b.nodeExpiryList(ctx, chat)
		return
	}
	b.nodeExpiryCard(ctx, chat, strings.TrimSpace(arg))
}

// --- мастер: срок аренды (settings master_expiry — единый источник) ---

// masterExpiry разбирает значение настройки (unix ts строкой). Пусто/мусор → 0.
func masterExpiry(raw string) int64 {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	var v int64
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 0
		}
		v = v*10 + int64(r-'0')
	}
	return v
}

// masterExpiryCard — карточка аренды мастера.
func (b *Bot) masterExpiryCard(ctx context.Context, chat int64) {
	mexp := masterExpiry(b.store.GetSetting("master_expiry", ""))
	now := time.Now().Unix()
	cur := "бессрочно"
	if mexp > 0 {
		days := (mexp - now) / 86400
		if days < 0 {
			cur = "⚠️ истекла " + time.Unix(mexp, 0).Format("02.01.2006")
		} else {
			cur = fmt.Sprintf("%s (осталось %d дн.)", time.Unix(mexp, 0).Format("02.01.2006"), days)
		}
	}
	msg := fmt.Sprintf("🖥 <b>Мастер %s</b>\n\nАренда: %s", esc(b.domain), cur)
	b.sendMessage(ctx, chat, msg, kb([][][2]string{
		{{"✏️ Ввести число дней", "mi:master"}},
		{{"♾ Бессрочно", "me:0"}},
		{{"⬅️ К списку", "nx:list"}},
	}))
}

// masterExpirySet — продлить срок аренды мастера (settings master_expiry).
func (b *Bot) masterExpirySet(ctx context.Context, chat int64, days string) {
	cur := masterExpiry(b.store.GetSetting("master_expiry", ""))
	n := atoiSafe(days)
	var exp int64
	if n > 0 {
		base := time.Now()
		if cur > base.Unix() {
			base = time.Unix(cur, 0)
		}
		exp = base.AddDate(0, 0, n).Unix()
	}
	if err := b.store.SetSetting("master_expiry", fmt.Sprintf("%d", exp)); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Ошибка записи: "+esc(err.Error()), "")
		return
	}
	label := fmt.Sprintf("+%d дней", n)
	if n == 0 {
		label = "бессрочно"
	}
	when := "бессрочно"
	if exp > 0 {
		when = time.Unix(exp, 0).Format("02.01.2006")
	}
	b.store.AddEvent("master_expiry", "ok", fmt.Sprintf("бот: аренда мастера → %s (%s)", when, label), "{}")
	b.sendMessage(ctx, chat, fmt.Sprintf("✅ Мастер: аренда обновлена — %s", when), "")
	b.masterExpiryCard(ctx, chat)
}