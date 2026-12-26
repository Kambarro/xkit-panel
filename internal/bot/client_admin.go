package bot

import (
	"context"
	"fmt"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Старый обработчик сохранён для совместимости; меню идёт через quickConfirm.
func (b *Bot) toggleClientAdmin(ctx context.Context, chat int64, email string) {
	cl, err := b.store.GetClient(email)
	if err != nil || cl == nil {
		b.sendMessage(ctx, chat, "Пользователь не найден.", mainMenu())
		return
	}
	b.setClientAccess(ctx, chat, email, !cl.Enabled, quickStamp(*cl))
}

func (b *Bot) setClientAccess(ctx context.Context, chat int64, email string, enable bool, stamp string) {
	unlock, err := b.store.LockClientAccess(ctx, email)
	if err != nil {
		b.sendMessage(ctx, chat, "Не удалось начать изменение доступа.", quickBack(email))
		return
	}
	cl, err := b.store.GetClient(email)
	if err != nil || cl == nil || cl.Enabled == enable || quickStamp(*cl) != stamp {
		unlock()
		b.sendMessage(ctx, chat, "Карточка устарела. Откройте её заново.", quickBack(email))
		return
	}
	msg := b.changeAccess(ctx, *cl, enable)
	unlock()
	if msg != "" {
		b.store.AddEvent("client_toggle", "error", "бот: "+email+": "+msg, "{}")
		b.sendMessage(ctx, chat, "⚠️ "+msg, quickBack(email))
		return
	}
	level, status := "warn", "приостановлен"
	if enable {
		level, status = "ok", "включён"
	}
	b.store.AddEvent("client_toggle", level, "клиент "+email+" "+status+" через бот", "{}")
	b.userCard(ctx, chat, email)
}

func (b *Bot) changeAccess(ctx context.Context, cl store.Client, enable bool) string {
	const uncertain = "Не удалось подтвердить состояние доступа. Проверьте пользователя в панели."
	if !enable {
		if b.provisionDelete == nil || b.provisionDelete(ctx, cl.Email) != nil {
			return "Не удалось полностью отозвать доступ. Пользователь не отключён. Повторите попытку."
		}
		if !b.writeEnabled(cl, false) {
			return uncertain
		}
		return ""
	}
	if limit := quickLimit(cl); limit != "" {
		return limit
	}
	if b.provisionCreate == nil {
		return "Выдача доступа недоступна. Проверьте подключение ядра в панели."
	}
	// HY2 собирает список из enabled=1. При отказе откатываем только ту же подписку.
	if !b.writeEnabled(cl, true) {
		return uncertain
	}
	if err := b.provisionCreate(ctx, cl.Email); err != nil {
		if err == ErrAccessUnconfirmed {
			return err.Error()
		}
		if !b.writeEnabled(cl, false) {
			return uncertain
		}
		return "Не удалось включить доступ. Подписка осталась приостановленной."
	}
	current, err := b.store.GetClient(cl.Email)
	if err != nil || current == nil || !current.Enabled || quickStamp(*current) != quickStamp(cl) || quickLimit(*current) != "" {
		return uncertain
	}
	if b.control != nil && b.control.HasLinks != nil && !b.control.HasLinks(current.UUID, current.Email, current.Name, current.SubID) {
		return uncertain
	}
	return ""
}

func (b *Bot) writeEnabled(cl store.Client, enable bool) bool {
	res, err := b.store.DB().Exec(`UPDATE clients SET enabled=?,updated_at=unixepoch(),
 tg_claim_token=CASE WHEN ? THEN tg_claim_token ELSE '' END
 WHERE email=? AND uuid=? AND sub_id=? AND enabled=?`, enable, enable, cl.Email, cl.UUID, cl.SubID, !enable)
	if err != nil {
		return false
	}
	n, err := res.RowsAffected()
	return err == nil && n == 1
}

// clientExpirySet — применить срок (callback ed:<email>:<days>). days=0 → бессрочно,
// иначе продление от max(now, текущий expiry).
func (b *Bot) clientExpirySet(ctx context.Context, chat int64, email, days string) {
	n, err := parseIntStrict(days)
	if err != nil || n > 3650 {
		b.sendMessage(ctx, chat, "⚠️ Введите число от 0 до 3650 (0 — бессрочно).", quickBack(email))
		return
	}
	unlock, err := b.store.LockClientAccess(ctx, email)
	if err != nil {
		b.sendMessage(ctx, chat, "Не удалось начать продление.", quickBack(email))
		return
	}
	cl := b.renewalClient(ctx, chat, email)
	if cl == nil {
		unlock()
		b.staleRenewal(ctx, chat)
		return
	}
	var exp int64
	if n > 0 {
		base := time.Now()
		if cl.Expiry > base.Unix() {
			base = time.Unix(cl.Expiry, 0)
		}
		exp = base.AddDate(0, 0, n).Unix()
	}
	var saved int64
	err = b.store.DB().QueryRowContext(ctx, `UPDATE clients SET expiry=?,updated_at=unixepoch()
 WHERE email=? AND uuid=? AND sub_id=? AND expiry=? RETURNING expiry`, exp, email, cl.UUID, cl.SubID, cl.Expiry).Scan(&saved)
	unlock()
	if err != nil || saved != exp {
		b.clearQuickInput(chat)
		b.sendMessage(ctx, chat, "⚠️ Не удалось подтвердить продление. Проверьте срок в карточке.", quickBack(email))
		return
	}
	label := fmt.Sprintf("+%d дней", n)
	if n == 0 {
		label = "бессрочно"
	}
	b.store.AddEvent("client_expiry", "ok", "срок "+email+" → "+label+" (бот)", "{}")
	b.finishEdit(ctx, chat, email)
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
	botUsername := b.store.GetSetting("tg_bot_username", "")
	if botUsername == "" {
		b.sendMessage(ctx, chat, "⚠️ Не удалось получить имя бота. Попробуйте позже.", quickBack(email))
		return
	}
	unlock, err := b.store.LockClientAccess(ctx, email)
	if err != nil {
		b.sendMessage(ctx, chat, "Не удалось проверить подписку.", quickBack(email))
		return
	}
	cl := b.menuClient(ctx, email)
	if cl == nil || !cl.Enabled || quickLimit(*cl) != "" || !b.owner(chat) {
		unlock()
		b.sendMessage(ctx, chat, "Приглашение доступно только для действующей подписки.", quickBack(email))
		return
	}
	token := GenerateClaimToken()
	err = b.store.IssueTelegramClaimFor(*cl, token)
	unlock()
	if err != nil {
		b.sendMessage(ctx, chat, "Не удалось создать приглашение. Проверьте, не привязан ли клиент к Telegram.", quickBack(email))
		return
	}
	link := fmt.Sprintf("https://t.me/%s?start=%s", botUsername, token)
	ctx = adminDelivery(ctx, chat, *cl)
	b.store.AddEvent("tg_claim", "ok", "бот создал ссылку-приглашение для "+email, "{}")
	b.sendMessage(ctx, chat, fmt.Sprintf("📲 <b>Приглашение в бот для %s</b>\n\nОтправьте клиенту ссылку:\n<tg-spoiler>%s</tg-spoiler>\n\nКлиент нажмёт «Start» — привяжется к подписке и увидит трафик, срок и ссылку подключения. Ссылка одноразовая, действует 24 часа. Новая ссылка отменяет предыдущую.", esc(clientDisplayName(*cl)), esc(link)),
		kb([][][2]string{
			{{"⬅️ Карточка", "u:" + email}},
		}), *cl)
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
