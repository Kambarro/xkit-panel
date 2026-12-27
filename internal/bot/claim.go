package bot

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/util"
	"strings"
	"time"
)

// INVITE-LINK самопривязки клиента к TG-боту (P0 #4, panels-research 3x-ui Invite Link).
// УРОК: админ генерит claim-token для клиента → ссылка t.me/<bot>?start=<token>.
// Первый открывший привязан (tg_chat_id). Лимит попыток — токен одноразовый (после привязки гаснет).
// Killer-UX для не-технаря: родственник сам смотрит трафик/срок/QR без админа.

// GenerateClaimToken — создаёт одноразовый токен привязки для клиента (админ/API).
func GenerateClaimToken() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// handleClaim — /start <token>: привязать chat к клиенту по токену.
func (b *Bot) handleClaim(ctx context.Context, chat int64, token string) {
	// Do not distinguish invalid, expired or already used links to outsiders.
	email, name, err := b.store.RedeemTelegramClaim(chat, token)
	if err != nil {
		return
	}
	b.store.AddEvent("tg_claim", "ok", fmt.Sprintf("клиент %s привязал Telegram", email), "{}")
	if name == "" {
		name = displayFromEmail(email)
	}
	b.sendMessage(ctx, chat, fmt.Sprintf("✅ <b>%s</b>, вы привязаны к подписке XKIT!\n\nТеперь вы можете смотреть трафик, срок и получать ссылку подключения прямо здесь.", esc(name)), clientMenuKB())
}

// A legacy chat with ambiguous links must not get an arbitrary subscription.
func (b *Bot) isLinkedClient(chat int64) bool {
	return b.linkedClient(chat) != nil
}
func (b *Bot) clientByChat(chat int64) (email, name, subID string, ok bool) {
	if cl := b.linkedClient(chat); cl != nil {
		return cl.Email, cl.Name, cl.SubID, true
	}
	return
}

// Read the binding and the subscription in a single SQLite snapshot.
func (b *Bot) linkedClient(chat int64) *store.Client {
	if chat <= 0 {
		return nil
	}
	var cl store.Client
	err := b.store.DB().QueryRow(`SELECT email,COALESCE(name,''),uuid,sub_id,country,expiry,quota_bytes,used_bytes FROM clients
 WHERE tg_chat_id=? AND enabled=1 AND (SELECT count(*) FROM clients WHERE tg_chat_id=?)=1`, chat, chat).
		Scan(&cl.Email, &cl.Name, &cl.UUID, &cl.SubID, &cl.Country, &cl.Expiry, &cl.QuotaBytes, &cl.UsedBytes)
	if err != nil || cl.SubID == "" {
		return nil
	}
	cl.Enabled = true
	return &cl
}

func clientMenuKB() string {
	return kb([][][2]string{
		{{"🔗 Подписка", "cl:sub"}, {"QR-код", "cl:qr"}},
		{{"🌍 Страна", "cl:country"}, {"🛡 Реклама", "cl:ads"}},
		{{"📲 Как подключиться", "cl:help"}, {"↻ Обновить", "cl:status"}},
	})
}
func (b *Bot) clientMenu(ctx context.Context, chat int64, text string) {
	switch text {
	case "/help":
		b.clientHelp(ctx, chat)
	case "/sub":
		b.clientSub(ctx, chat)
	default:
		b.clientStatus(ctx, chat)
	}
}
func (b *Bot) clientStatus(ctx context.Context, chat int64) {
	c := b.linkedClient(chat)
	if c == nil || !matchesTarget(ctx, *c) {
		return
	}
	ctx = context.WithValue(ctx, clientTarget{}, refFor(*c))
	email, name := c.Email, c.Name
	if name == "" {
		name = displayFromEmail(email)
	}
	country := c.Country
	if country == "" || strings.EqualFold(country, "any") {
		country = "Автоматически"
	}
	state, quota, until := "🟢 Активна", "без ограничений", "бессрочно"
	if c.QuotaBytes > 0 {
		quota = humanBytesBot(c.QuotaBytes)
		if c.UsedBytes >= c.QuotaBytes {
			state = "🔴 Трафик исчерпан"
		}
	}
	if c.Expiry > 0 {
		until = time.Unix(c.Expiry, 0).UTC().Format("02.01.2006 15:04 UTC")
		if c.Expiry <= nowUnix() {
			state = "🔴 Срок истёк"
		}
	}
	ads := "нет данных"
	if level, err := b.store.AdsBlockChecked(ctx, email); err == nil {
		ads = adsBlockLabel(level)
	}
	msg := fmt.Sprintf("👤 <b>%s</b> · %s\n\nСрок: %s\nТрафик: %s / %s\nСтрана: %s\nБлокировка: %s", esc(name), state, until, humanBytesBot(c.UsedBytes), quota, esc(country), ads)
	b.sendMessage(ctx, chat, msg, clientMenuKB())
}
func (b *Bot) personalURL(ctx context.Context, chat int64) (context.Context, string) {
	cl := b.linkedClient(chat)
	if cl == nil || !matchesTarget(ctx, *cl) {
		return ctx, ""
	}
	ctx = context.WithValue(ctx, clientTarget{}, refFor(*cl))
	delivery := context.WithValue(ctx, deliveryKey{}, subscriptionDelivery{chat: chat, personal: true})
	link := b.quickSubscriptionURL(delivery, *cl)
	if link == "" {
		b.sendMessage(ctx, chat, "Подписка недоступна. Проверьте срок и лимит или обратитесь к администратору.", clientMenuKB())
	}
	return delivery, link
}
func (b *Bot) clientSub(ctx context.Context, chat int64) {
	ctx, link := b.personalURL(ctx, chat)
	link = esc(link)
	if link == "" {
		return
	}
	b.sendMessage(ctx, chat, "🔗 <b>Моя подписка</b>\n\nСкопируйте ссылку в INCY или Happ:\n<pre>"+link+"</pre>\n<a href=\""+link+"\">Открыть страницу подписки</a>\n\nНе передавайте ссылку посторонним.", clientMenuKB())
}
func (b *Bot) clientHelp(ctx context.Context, chat int64) {
	ctx, link := b.personalURL(ctx, chat)
	link = esc(link)
	if link == "" {
		return
	}
	b.sendMessage(ctx, chat, "📲 <b>Как подключиться</b>\n\n1. Откройте <a href=\""+link+"\">страницу подписки</a> и выберите приложение. Рекомендуем INCY, альтернатива — Happ.\n2. Скопируйте ссылку в приложение или отсканируйте QR-код с другого экрана.\n3. Включите подключение.\n\nДополнительные способы подключения указаны на вашей странице.", clientMenuKB())
}

func (b *Bot) subscriptionQR(ctx context.Context, chat int64, email string, personal bool) {
	var link string
	if personal {
		ctx, link = b.personalURL(ctx, chat)
		if link == "" {
			return
		}
	} else {
		if !b.owner(chat) {
			return
		}
		if c := b.menuClient(ctx, email); c != nil {
			delivery := adminDelivery(ctx, chat, *c)
			link = b.quickSubscriptionURL(delivery, *c)
			if link != "" {
				ctx = delivery
			}
		}
		if link == "" {
			b.sendMessage(ctx, chat, "Подписка недоступна.", mainMenu())
			return
		}
	}
	png, err := httpx.QRPNG(link)
	if err == nil {
		err = b.sendAttachment(ctx, chat, "photo", "subscription.png", "QR-код подписки. Не передавайте посторонним.", bytes.NewReader(png))
	}
	if err != nil {
		if !b.deliveryAllowed(ctx) {
			return
		}
		if personal {
			b.clientSub(ctx, chat)
		} else if b.owner(chat) {
			b.userSubscription(ctx, chat, email)
		}
		return
	}
	// A photo is a new message. Keep the menu accessible after its one-shot button.
	if personal {
		b.clientStatus(ctx, chat)
	} else if b.owner(chat) {
		b.userCard(ctx, chat, email)
	}
}

func humanBytesBot(n int64) string { return util.HumanBytes(n) }
func nowUnix() int64               { return util.NowUnix() }
