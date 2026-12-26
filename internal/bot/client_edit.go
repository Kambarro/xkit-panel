package bot

// client_edit.go — редактирование клиента в боте по единому принципу панели:
// «показываем текущее значение → ставим своё число → Применить».
// Срок: добавить дни (0 = бессрочно). Трафик: ГБ (0 = безлимит).
// Устройства: лимит (0 = безлимит). Плюс страна выхода и комментарий.

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// parseIntStrict — только цифры, без знаков/пробелов.
func parseIntStrict(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("пусто")
	}
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("не число")
		}
		n = n*10 + int(r-'0')
		if n > 1000000 {
			return 0, fmt.Errorf("слишком большое")
		}
	}
	return n, nil
}

// daysLeftStr — «осталось N дн.» (0 если истёк/бессрочно).
func daysLeftStr(exp int64) (string, int) {
	if exp == 0 {
		return "бессрочно", 0
	}
	left := int((exp - time.Now().Unix()) / 86400)
	if left < 0 {
		left = 0
	}
	if exp <= time.Now().Unix() {
		return "истёк " + time.Unix(exp, 0).Format("02.01.2006"), 0
	}
	return fmt.Sprintf("до %s (осталось %d дн.)", time.Unix(exp, 0).Format("02.01.2006"), left), left
}

// clientNote — комментарий клиента ("" если нет).
func (b *Bot) clientNote(email string) string {
	var note string
	b.store.DB().QueryRow(`SELECT note FROM clients WHERE email=?`, email).Scan(&note)
	return note
}

func (b *Bot) renewalClient(ctx context.Context, chat int64, email string) *store.Client {
	cl := b.menuClient(ctx, email)
	if ref, bound := ctx.Value(clientTarget{}).(clientRef); bound && (cl == nil || ref.expiry != cl.Expiry || !b.owner(chat)) {
		return nil
	}
	return cl
}

func (b *Bot) staleRenewal(ctx context.Context, chat int64) {
	b.clearQuickInput(chat)
	b.sendMessage(ctx, chat, "Карточка устарела. Откройте её заново.", kb([][][2]string{{{"⬅️ Пользователи", "m:users"}}}))
}

// clientExpiryMenu — продление не меняет трафик и не включает доступ.
func (b *Bot) clientExpiryMenu(ctx context.Context, chat int64, email string) {
	cl := b.renewalClient(ctx, chat, email)
	if cl == nil {
		b.staleRenewal(ctx, chat)
		return
	}
	cur, _ := daysLeftStr(cl.Expiry)
	prompt := "Сколько дней добавить к оставшемуся сроку? Если срок истёк, отсчёт начнётся сегодня."
	if cl.Expiry == 0 {
		prompt = "Сейчас срок не ограничен. Если выберете число дней, новый срок начнётся сегодня."
	}
	if !cl.Enabled {
		prompt += "\nДоступ останется приостановленным."
	}
	b.sendMessage(ctx, chat, fmt.Sprintf("📅 <b>%s</b>\nСрок: %s\n\n%s", esc(clientDisplayName(*cl)), esc(cur), prompt), kb([][][2]string{
		{{"+30 дней", "ed:" + email + ":30"}, {"+90 дней", "ed:" + email + ":90"}},
		{{"Своё число дней", "ei:" + email}, {"♾ Бессрочно", "ed:" + email + ":0"}},
		{{"⬅️ Карточка", "u:" + email}},
	}), *cl)
}

// clientQuotaMenu — экран лимита трафика: текущее/использовано + «Изменить».
func (b *Bot) clientQuotaMenu(ctx context.Context, chat int64, email string) {
	var qb, used int64
	if err := b.store.DB().QueryRow(`SELECT quota_bytes, used_bytes FROM clients WHERE email=?`, email).Scan(&qb, &used); err != nil {
		b.sendMessage(ctx, chat, "Пользователь не найден.", mainMenu())
		return
	}
	cur := "безлимит"
	if qb > 0 {
		cur = humanBytes(qb)
	}
	b.sendMessage(ctx, chat, fmt.Sprintf("📊 <b>%s</b>\nЛимит: %s · использовано: %s\n\nВведите новый лимит в ГБ и нажмите «Применить» (0 — безлимит).", esc(b.displayNameByEmail(email)), cur, humanBytes(used)),
		kb([][][2]string{
			{{"✏️ Изменить", "qi:" + email}, {"♾ Безлимит", "qd:" + email + ":0"}},
			{{"⬅️ Карточка", "u:" + email}},
		}))
}

// clientHWIDMenuAdmin — экран лимита устройств: текущее + «Изменить».
func (b *Bot) clientHWIDMenuAdmin(ctx context.Context, chat int64, email string) {
	limit := b.store.ClientHWIDLimit(email)
	cur := "безлимит"
	if limit > 0 {
		cur = fmt.Sprintf("%d", limit)
	}
	b.sendMessage(ctx, chat, fmt.Sprintf("📱 <b>%s</b>\nЛимит устройств: %s\n\nВведите новый лимит и нажмите «Применить» (0 — безлимит).", esc(b.displayNameByEmail(email)), cur),
		kb([][][2]string{
			{{"✏️ Изменить", "hi:" + email}, {"♾ Безлимит", "hls:" + email + ":0"}},
			{{"⬅️ Карточка", "u:" + email}},
		}))
}

// adminCountryMenu — смена страны выхода админом (cs:<email>).
func (b *Bot) adminCountryMenu(ctx context.Context, chat int64, email string) {
	var cur string
	b.store.DB().QueryRow(`SELECT country FROM clients WHERE email=?`, email).Scan(&cur)
	if cur == "" {
		cur = "any"
	}
	countries := b.nodeCountries()
	var rows [][][2]string
	var line [][2]string
	for _, c := range countries {
		line = append(line, [2]string{flagEmoji(c) + " " + c, "csd:" + email + ":" + c})
		if len(line) == 3 {
			rows = append(rows, line)
			line = nil
		}
	}
	if len(line) > 0 {
		rows = append(rows, line)
	}
	rows = append(rows, [][2]string{{"🌐 Авто (лучшая нода)", "csd:" + email + ":any"}})
	rows = append(rows, [][2]string{{"⬅️ Карточка", "u:" + email}})
	b.sendMessage(ctx, chat, fmt.Sprintf("🌍 <b>%s</b>\nТекущая страна: %s\n\nВыберите страну выхода:", esc(b.displayNameByEmail(email)), esc(cur)), kb(rows))
}

// adminCountrySet — применить страну (csd:<email>:<C>).
func (b *Bot) adminCountrySet(ctx context.Context, chat int64, rest string) {
	email, country := splitCallback(rest)
	if _, err := b.store.ChangeClientCountry(email, country, 0, "admin"); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Не удалось сменить страну: "+esc(err.Error()), "")
		return
	}
	b.store.AddEvent("client_country", "ok", fmt.Sprintf("страна %s → %s (бот, админ)", email, country), "{}")
	b.userCard(ctx, chat, email)
}

// Промпты ручного ввода (шаг = client_*).
func (b *Bot) clientExpiryPrompt(ctx context.Context, chat int64, email string) {
	cl := b.renewalClient(ctx, chat, email)
	if cl == nil {
		b.staleRenewal(ctx, chat)
		return
	}
	b.mu.Lock()
	b.states[chat] = &addState{Step: "client_expiry", Email: email, renewal: refFor(*cl)}
	b.mu.Unlock()
	b.sendMessage(ctx, chat, "Сколько дней добавить? Введите от 1 до 3650 или 0 для бессрочного доступа.", quickBack(email), *cl)
}

func (b *Bot) clientQuotaPrompt(ctx context.Context, chat int64, email string) {
	b.setEditState(chat, "client_quota", email)
	b.sendMessage(ctx, chat, "Введите лимит трафика в ГБ (0 — безлимит, максимум 102400):", "")
}

func (b *Bot) clientHWIDPrompt(ctx context.Context, chat int64, email string) {
	b.setEditState(chat, "client_hwid", email)
	b.sendMessage(ctx, chat, "Введите лимит устройств (0 — безлимит, максимум 100):", "")
}

func (b *Bot) clientNotePrompt(ctx context.Context, chat int64, email string) {
	b.setEditState(chat, "client_note", email)
	b.sendMessage(ctx, chat, "Введите комментарий (до 500 символов). Отправьте «-», чтобы очистить:", "")
}

func (b *Bot) setEditState(chat int64, step, email string) {
	b.mu.Lock()
	b.states[chat] = &addState{Step: step, Email: email}
	b.mu.Unlock()
}

// Ручной ввод и кнопки продлевают на одинаковых условиях.
func (b *Bot) applyClientExpiry(ctx context.Context, chat int64, email, text string) {
	b.clientExpirySet(ctx, chat, email, text)
}

// applyClientQuota — лимит в ГБ (0 = безлимит), счётчик использованного не трогаем.
func (b *Bot) applyClientQuota(ctx context.Context, chat int64, email, text string) {
	n, err := parseIntStrict(text)
	if err != nil || n < 0 || n > 102400 {
		b.sendMessage(ctx, chat, "⚠️ Введите число ГБ от 0 до 102400 (0 — безлимит).", "")
		return
	}
	var qb int64
	if n > 0 {
		qb = int64(n) * 1024 * 1024 * 1024
	}
	if _, err := b.store.DB().Exec(`UPDATE clients SET quota_bytes=?, updated_at=strftime('%s','now') WHERE email=?`, qb, email); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Ошибка записи: "+esc(err.Error()), "")
		return
	}
	label := fmt.Sprintf("%d ГБ", n)
	if n == 0 {
		label = "безлимит"
	}
	b.store.AddEvent("client_quota", "ok", "лимит "+email+" → "+label+" (бот)", "{}")
	b.finishEdit(ctx, chat, email)
}

// applyClientHWID — лимит устройств (0 = безлимит).
func (b *Bot) applyClientHWID(ctx context.Context, chat int64, email, text string) {
	n, err := parseIntStrict(text)
	if err != nil || n < 0 || n > 100 {
		b.sendMessage(ctx, chat, "⚠️ Введите число от 0 до 100 (0 — безлимит).", "")
		return
	}
	if err := b.store.SetClientHWIDLimit(email, n); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Ошибка записи: "+esc(err.Error()), "")
		return
	}
	b.store.AddEvent("hwid_limit", "ok", fmt.Sprintf("лимит устройств %s → %d (бот)", email, n), "{}")
	b.finishEdit(ctx, chat, email)
}

// applyClientNote — комментарий (до 500), «-» очищает.
func (b *Bot) applyClientNote(ctx context.Context, chat int64, email, text string) {
	note := strings.TrimSpace(text)
	if note == "-" {
		note = ""
	}
	if len([]rune(note)) > 500 {
		b.sendMessage(ctx, chat, "⚠️ Комментарий длиннее 500 символов — сократите.", "")
		return
	}
	if _, err := b.store.DB().Exec(`UPDATE clients SET note=?, updated_at=strftime('%s','now') WHERE email=?`, note, email); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Ошибка записи: "+esc(err.Error()), "")
		return
	}
	b.finishEdit(ctx, chat, email)
}

// finishEdit — очистить состояние и вернуть карточку клиента.
func (b *Bot) finishEdit(ctx context.Context, chat int64, email string) {
	b.userCard(ctx, chat, email)
}
