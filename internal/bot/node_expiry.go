package bot

// Редактирование сроков аренды нод из бота. ЕДИНЫЙ ИСТОЧНИК ПРАВДЫ —
// таблица nodes.expiry (тот же, что пишет веб-панель через /api/rental).
// Бот не хранит копий: читает и обновляет ту же строку + пишет событие
// node_settings, как API. Логика продления общая: от max(now, expiry).

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Keep the same calendar day on the dashboard, cards and reminders, even
// when the host and the browser are on opposite sides of UTC midnight.
func rentalLabel(now time.Time, expiry int64, layout string) string {
	if expiry == 0 {
		return "бессрочно"
	}
	date := time.Unix(expiry, 0).UTC().Format(layout)
	if expiry < now.Unix() {
		return "⚠️ истекла " + date
	}
	return fmt.Sprintf("до %s (%d дн.)", date, store.RentalDays(now, expiry))
}

// nodeExpiryList — список нод с датами аренды, каждая кнопкой (callback nx:<id>).
// Первой строкой — мастер (settings master_expiry, тот же приём, что у нод).
func (b *Bot) nodeExpiryList(ctx context.Context, chat int64) {
	now := time.Now()
	var kbdRows [][][2]string
	rent := rentalLabel(now, b.store.MasterExpiry(), "02.01.06")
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
		rent := rentalLabel(now, exp, "02.01.06")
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
	cur := rentalLabel(time.Now(), exp, "02.01.2006")
	msg := fmt.Sprintf("📅 <b>%s</b> [%s]\n\nАренда: %s", esc(name), esc(country), cur)
	b.sendMessage(ctx, chat, msg, kb([][][2]string{
		{{"✏️ Продлить на … дней", "ni:" + id}},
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
	exp, n, ok := b.extendRental(ctx, chat, "node", id, cur, days)
	if !ok {
		return
	}
	label := fmt.Sprintf("+%d дней", n)
	if n == 0 {
		label = "бессрочно"
	}
	when := "бессрочно"
	if exp > 0 {
		when = time.Unix(exp, 0).UTC().Format("02.01.2006")
	}
	b.store.AddEvent("node_settings", "ok", fmt.Sprintf("бот: аренда ноды %s → %s (%s)", name, when, label), "{}")
	b.sendMessage(ctx, chat, fmt.Sprintf("✅ <b>%s</b>: аренда обновлена — %s", esc(name), when), "")
	b.nodeExpiryCard(ctx, chat, id)
}

// The bot has a dedicated extension action. Preserve previously sent buttons:
// a positive day count adds time; only the explicit zero callback clears it.
func (b *Bot) extendRental(ctx context.Context, chat int64, target, id string, cur int64, days string) (int64, int, bool) {
	n, err := strconv.Atoi(days)
	if err != nil || n < 0 || n > 3650 || (n == 0 && days != "0") {
		b.sendMessage(ctx, chat, "Неверный срок аренды. Откройте список заново.", mainMenu())
		return 0, 0, false
	}
	value := "forever"
	if n > 0 {
		value = "+" + strconv.Itoa(n)
	}
	exp, err := store.RentalExpiry(time.Now(), cur, value)
	if err == nil {
		err = b.store.SaveRental(target, id, cur, exp)
	}
	if err != nil {
		msg := "Не удалось сохранить срок аренды. Проверьте текущую дату."
		if errors.Is(err, store.ErrRentalChanged) {
			msg = "Срок уже изменён. Откройте список и проверьте дату."
		}
		b.sendMessage(ctx, chat, msg, mainMenu())
		return 0, 0, false
	}
	return exp, n, true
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
	b.sendMessage(ctx, chat, fmt.Sprintf("✏️ На сколько дней продлить аренду %s? Введите от 1 до 3650.\nНапример: +30. Если срок ещё не истёк, дни добавятся к нему.\n\nОтмена — /menu.", what), "")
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
	if b.states[chat] != st {
		b.mu.Unlock()
		return
	}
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

// masterExpiryCard — карточка аренды мастера.
func (b *Bot) masterExpiryCard(ctx context.Context, chat int64) {
	cur := rentalLabel(time.Now(), b.store.MasterExpiry(), "02.01.2006")
	msg := fmt.Sprintf("🖥 <b>Мастер %s</b>\n\nАренда: %s", esc(b.domain), cur)
	b.sendMessage(ctx, chat, msg, kb([][][2]string{
		{{"✏️ Продлить на … дней", "mi:master"}},
		{{"♾ Бессрочно", "me:0"}},
		{{"⬅️ К списку", "nx:list"}},
	}))
}

// masterExpirySet — продлить срок аренды мастера (settings master_expiry).
func (b *Bot) masterExpirySet(ctx context.Context, chat int64, days string) {
	cur := b.store.MasterExpiry()
	exp, n, ok := b.extendRental(ctx, chat, "master", "", cur, days)
	if !ok {
		return
	}
	label := fmt.Sprintf("+%d дней", n)
	if n == 0 {
		label = "бессрочно"
	}
	when := "бессрочно"
	if exp > 0 {
		when = time.Unix(exp, 0).UTC().Format("02.01.2006")
	}
	b.store.AddEvent("master_expiry", "ok", fmt.Sprintf("бот: аренда мастера → %s (%s)", when, label), "{}")
	b.sendMessage(ctx, chat, fmt.Sprintf("✅ Мастер: аренда обновлена — %s", when), "")
	b.masterExpiryCard(ctx, chat)
}
