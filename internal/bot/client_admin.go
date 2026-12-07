package bot

// Админ-действия по клиенту из карточки: вкл/выкл, срок, лимит, приглашение
// в бот (invite-link), отвязка Telegram. УРОКИ XKIT:
//  - fail-closed: отзыв live-доступа не удался → состояние в БД НЕ меняем;
//  - необратимые операции — только через подтверждение (удаление — handlers.go);
//  - callback_data ≤ 64 байт: короткие префиксы t:/e:/ed:/q:/qd:/i:/un:.

import (
	"context"
	"fmt"
	"time"
)

// toggleClientAdmin — включить/выключить клиента (callback t:<email>).
func (b *Bot) toggleClientAdmin(ctx context.Context, chat int64, email string) {
	var enabled int
	if err := b.store.DB().QueryRow(`SELECT enabled FROM clients WHERE email=?`, email).Scan(&enabled); err != nil {
		b.sendMessage(ctx, chat, "Пользователь не найден.", mainMenu())
		return
	}
	if enabled == 1 {
		// Выключение: сначала отзываем live-доступ (fail-closed).
		if b.provisionDelete != nil {
			if err := b.provisionDelete(ctx, email); err != nil {
				b.store.AddEvent("client_toggle", "error", "бот: отзыв доступа при отключении "+email+" провален: "+err.Error(), "{}")
				b.sendMessage(ctx, chat, "⚠️ Не удалось отозвать доступ: "+esc(err.Error())+"\nПользователь <b>не отключён</b>. Повторите.", "")
				return
			}
		}
		if _, err := b.store.DB().Exec(`UPDATE clients SET enabled=0, updated_at=strftime('%s','now') WHERE email=?`, email); err != nil {
			b.sendMessage(ctx, chat, "⚠️ Ошибка записи: "+esc(err.Error()), "")
			return
		}
		b.store.AddEvent("client_toggle", "warn", "клиент "+email+" отключён через бот", "{}")
	} else {
		// Включение: сначала выдаём доступ, потом enabled=1.
		if b.provisionCreate != nil {
			if err := b.provisionCreate(ctx, email); err != nil {
				b.store.AddEvent("client_toggle", "error", "бот: выдача доступа при включении "+email+" провалена: "+err.Error(), "{}")
				b.sendMessage(ctx, chat, "⚠️ Не удалось выдать доступ: "+esc(err.Error())+"\nПользователь остался отключённым.", "")
				return
			}
		}
		if _, err := b.store.DB().Exec(`UPDATE clients SET enabled=1, updated_at=strftime('%s','now') WHERE email=?`, email); err != nil {
			b.sendMessage(ctx, chat, "⚠️ Ошибка записи: "+esc(err.Error()), "")
			return
		}
		b.store.AddEvent("client_toggle", "ok", "клиент "+email+" включён через бот", "{}")
	}
	b.userCard(ctx, chat, email)
}

// clientExpiryMenu — меню изменения срока (callback e:<email>).
func (b *Bot) clientExpiryMenu(ctx context.Context, chat int64, email string) {
	var exp int64
	if err := b.store.DB().QueryRow(`SELECT expiry FROM clients WHERE email=?`, email).Scan(&exp); err != nil {
		b.sendMessage(ctx, chat, "Пользователь не найден.", mainMenu())
		return
	}
	cur := "бессрочно"
	if exp > 0 {
		cur = time.Unix(exp, 0).Format("02.01.2006")
	}
	b.sendMessage(ctx, chat, fmt.Sprintf("📅 <b>%s</b>\nТекущий срок: %s\n\nПродлить от текущей даты окончания:", esc(email), cur),
		kb([][][2]string{
			{{"+30 дней", "ed:" + email + ":30"}, {"+90 дней", "ed:" + email + ":90"}},
			{{"+365 дней", "ed:" + email + ":365"}, {"♾ Бессрочно", "ed:" + email + ":0"}},
			{{"⬅️ Карточка", "u:" + email}},
		}))
}

// clientExpirySet — применить срок (callback ed:<email>:<days>). days=0 → бессрочно,
// иначе продление от max(now, текущий expiry).
func (b *Bot) clientExpirySet(ctx context.Context, chat int64, email, days string) {
	var cur int64
	if err := b.store.DB().QueryRow(`SELECT expiry FROM clients WHERE email=?`, email).Scan(&cur); err != nil {
		b.sendMessage(ctx, chat, "Пользователь не найден.", mainMenu())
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
	if _, err := b.store.DB().Exec(`UPDATE clients SET expiry=?, updated_at=strftime('%s','now') WHERE email=?`, exp, email); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Ошибка записи: "+esc(err.Error()), "")
		return
	}
	label := fmt.Sprintf("+%d дней", n)
	if n == 0 {
		label = "бессрочно"
	}
	b.store.AddEvent("client_expiry", "ok", "срок "+email+" → "+label+" (бот)", "{}")
	b.userCard(ctx, chat, email)
}

// clientQuotaMenu — меню лимита трафика (callback q:<email>).
func (b *Bot) clientQuotaMenu(ctx context.Context, chat int64, email string) {
	var qb int64
	if err := b.store.DB().QueryRow(`SELECT quota_bytes FROM clients WHERE email=?`, email).Scan(&qb); err != nil {
		b.sendMessage(ctx, chat, "Пользователь не найден.", mainMenu())
		return
	}
	cur := "безлимит"
	if qb > 0 {
		cur = humanBytes(qb)
	}
	b.sendMessage(ctx, chat, fmt.Sprintf("📊 <b>%s</b>\nТекущий лимит: %s\n\nВыберите новый лимит (счётчик использованного не сбрасывается):", esc(email), cur),
		kb([][][2]string{
			{{"50 ГБ", "qd:" + email + ":50"}, {"100 ГБ", "qd:" + email + ":100"}},
			{{"200 ГБ", "qd:" + email + ":200"}, {"500 ГБ", "qd:" + email + ":500"}},
			{{"♾ Безлимит", "qd:" + email + ":0"}},
			{{"⬅️ Карточка", "u:" + email}},
		}))
}

// clientQuotaSet — применить лимит (callback qd:<email>:<gb>). 0 → безлимит.
func (b *Bot) clientQuotaSet(ctx context.Context, chat int64, email, gb string) {
	var exists string
	if err := b.store.DB().QueryRow(`SELECT email FROM clients WHERE email=?`, email).Scan(&exists); err != nil {
		b.sendMessage(ctx, chat, "Пользователь не найден.", mainMenu())
		return
	}
	n := atoiSafe(gb)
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
	b.userCard(ctx, chat, email)
}

// inviteToBot — одноразовая ссылка привязки клиента к боту (callback i:<email>).
func (b *Bot) inviteToBot(ctx context.Context, chat int64, email string) {
	var exists string
	if err := b.store.DB().QueryRow(`SELECT email FROM clients WHERE email=?`, email).Scan(&exists); err != nil {
		b.sendMessage(ctx, chat, "Пользователь не найден.", mainMenu())
		return
	}
	botUsername := b.store.GetSetting("tg_bot_username", "")
	if botUsername == "" {
		b.sendMessage(ctx, chat, "⚠️ Бот пока не определил свой username (нет связи с Telegram). Попробуйте позже.", "")
		return
	}
	token := GenerateClaimToken()
	if _, err := b.store.DB().Exec(`UPDATE clients SET tg_claim_token=?, updated_at=strftime('%s','now') WHERE email=?`, token, email); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Ошибка записи: "+esc(err.Error()), "")
		return
	}
	link := fmt.Sprintf("https://t.me/%s?start=%s", botUsername, token)
	b.store.AddEvent("tg_claim", "ok", "invite-link создан через бот для "+email, "{}")
	b.sendMessage(ctx, chat, fmt.Sprintf("📲 <b>Приглашение в бот для %s</b>\n\nОтправьте клиенту ссылку:\n<tg-spoiler>%s</tg-spoiler>\n\nКлиент нажмёт «Start» — привяжется к подписке и увидит трафик, срок и ссылку подключения. Ссылка одноразовая.", esc(email), esc(link)),
		kb([][][2]string{
			{{"⬅️ Карточка", "u:" + email}},
		}))
}

// unlinkTG — отвязать Telegram от клиента (callback un:<email>).
func (b *Bot) unlinkTG(ctx context.Context, chat int64, email string) {
	if _, err := b.store.DB().Exec(`UPDATE clients SET tg_chat_id=0, tg_claim_token='', updated_at=strftime('%s','now') WHERE email=?`, email); err != nil {
		b.sendMessage(ctx, chat, "⚠️ Ошибка записи: "+esc(err.Error()), "")
		return
	}
	b.store.AddEvent("tg_claim", "warn", "Telegram отвязан от "+email+" (бот)", "{}")
	b.userCard(ctx, chat, email)
}