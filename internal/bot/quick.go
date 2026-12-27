package bot

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

var errClientExists = errors.New("Пользователь уже существует. Выберите другое имя.")

// Partial provisioning is not safe to roll back by deleting only the DB record.
var ErrAccessUnconfirmed = errors.New("Доступ мог примениться частично. Проверьте пользователя в панели.")

func (b *Bot) quickCreate(ctx context.Context, cl store.Client) error {
	if b.provisionCreate == nil {
		return errors.New("Выдача доступа недоступна. Проверьте подключение ядра в панели.")
	}
	unlock, err := b.store.LockClientAccess(ctx, cl.Email)
	if err != nil {
		return errors.New("Не удалось начать создание пользователя.")
	}
	defer unlock()
	err = b.saveClient(ctx, cl, 0, "")
	if errors.Is(err, errClientExists) {
		return errClientExists
	}
	if err == nil {
		var ok int
		err = b.store.DB().QueryRowContext(ctx, `SELECT 1 FROM clients WHERE email=? AND uuid=? AND sub_id=? AND enabled=1
 AND country='any' AND expiry=0 AND quota_bytes=0 AND hwid_limit=0`, cl.Email, cl.UUID, cl.SubID).Scan(&ok)
	}
	if err != nil {
		b.store.AddEvent("client_created", "error", "бот: не удалось подтвердить создание "+cl.Email, "{}")
		if err == ErrAccessUnconfirmed {
			return err
		}
		return errors.New("Не удалось подтвердить создание. Проверьте список пользователей перед повтором.")
	}
	b.store.AddEvent("client_created", "ok", "клиент "+cl.Email+" создан через бот (any)", "{}")
	return nil
}

func quickLimit(cl store.Client) string {
	if cl.Expiry > 0 && cl.Expiry <= time.Now().Unix() {
		return "Срок подписки истёк. Продлите её."
	}
	if cl.QuotaBytes > 0 && cl.UsedBytes >= cl.QuotaBytes {
		return "Трафик исчерпан. Проверьте лимит в панели."
	}
	return ""
}

type deliveryKey struct{}

type subscriptionDelivery struct {
	chat     int64
	personal bool
}

func adminDelivery(ctx context.Context, chat int64, cl store.Client) context.Context {
	ctx = context.WithValue(ctx, clientTarget{}, refFor(cl))
	return context.WithValue(ctx, deliveryKey{}, subscriptionDelivery{chat: chat})
}

// Recheck after rendering, including retries after a failed edit or photo.
func (b *Bot) deliveryAllowed(ctx context.Context) bool {
	d, guarded := ctx.Value(deliveryKey{}).(subscriptionDelivery)
	if !guarded {
		return true
	}
	ref, ok := ctx.Value(clientTarget{}).(clientRef)
	if !ok {
		return false
	}
	if d.personal {
		cl := b.linkedClient(d.chat)
		return cl != nil && ref.matches(*cl) && quickLimit(*cl) == ""
	}
	cl := b.menuClient(ctx, ref.email)
	return cl != nil && cl.Enabled && quickLimit(*cl) == "" && b.owner(d.chat)
}

func (b *Bot) quickSubscriptionURL(ctx context.Context, cl store.Client) string {
	if !cl.Enabled || quickLimit(cl) != "" || (b.control != nil && b.control.HasLinks != nil && !b.control.HasLinks(cl.UUID, cl.Email, cl.Name, cl.SubID)) {
		return ""
	}
	// Публичная выдача вернёт 503, если настройки не прочитались.
	if _, err := b.store.ReadSubscriptionPolicy(ctx, cl.Email); err != nil {
		return ""
	}
	if _, err := b.store.GetExcludeApps(); err != nil {
		return ""
	}
	prefix, err := b.store.GetSettingChecked("sub_prefix", "")
	if err != nil {
		return ""
	}
	if prefix == "" {
		prefix = b.store.SubPrefix()
		if b.store.GetSetting("sub_prefix", "") != prefix {
			return ""
		}
	}
	for _, part := range []string{prefix, cl.SubID} {
		if part == "" || part == "." || part == ".." || url.PathEscape(part) != part {
			return ""
		}
	}
	link := fmt.Sprintf("https://%s/%s/%s", b.domain, prefix, cl.SubID)
	u, err := url.Parse(link)
	if err != nil || u.Hostname() == "" || u.Host != b.domain || u.User != nil {
		return ""
	}
	if !b.deliveryAllowed(ctx) {
		return ""
	}
	return link
}

func quickBack(email string) string {
	return kb([][][2]string{{{"⬅️ Карточка", "u:" + email}}})
}

func (b *Bot) quickAction(ctx context.Context, chat int64, rest string) {
	action, arg := splitCallback(rest)
	switch action {
	case "search":
		b.setEditState(chat, "quick_search", "")
		b.sendMessage(ctx, chat, "Введите имя или часть имени.", kb([][][2]string{{{"⬅️ Пользователи", "m:users"}}}))
	case "pause", "enable":
		b.quickConfirm(ctx, chat, arg, action == "enable")
	case "confirm_pause", "confirm_enable":
		stamp, email := splitCallback(arg)
		if stamp != "" && email != "" {
			b.setClientAccess(ctx, chat, email, action == "confirm_enable", stamp)
		}
	case "page":
		n, query := splitCallback(arg)
		page, err := strconv.Atoi(n)
		if err == nil && query != "" {
			b.quickList(ctx, chat, page, query)
		}
	}
}

func (b *Bot) quickSearch(ctx context.Context, chat int64, text string) {
	query := strings.TrimSpace(text)
	if query == "" || len([]rune(query)) > 128 {
		b.sendMessage(ctx, chat, "Введите от 1 до 128 символов имени.", kb([][][2]string{{{"⬅️ Пользователи", "m:users"}}}))
		return
	}
	b.quickList(ctx, chat, 0, strings.ToLower(query))
}

// Привязываем подтверждение к подписке, а не только к повторно используемому имени.
func quickStamp(cl store.Client) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(cl.UUID+"\x00"+cl.SubID)))
}

func (b *Bot) quickConfirm(ctx context.Context, chat int64, email string, enable bool) {
	cl, err := b.store.GetClient(email)
	if err != nil || cl == nil || cl.Enabled == enable {
		b.sendMessage(ctx, chat, "Карточка устарела. Откройте её заново.", quickBack(email))
		return
	}
	label, action := "Приостановить", "confirm_pause"
	if enable {
		if limit := quickLimit(*cl); limit != "" {
			b.sendMessage(ctx, chat, limit, quickBack(email))
			return
		}
		label, action = "Включить", "confirm_enable"
	}
	b.sendMessage(ctx, chat, fmt.Sprintf("%s доступ для <b>%s</b>?", label, esc(clientDisplayName(*cl))), kb([][][2]string{
		{{"Да, " + strings.ToLower(label), "quick:" + action + ":" + quickStamp(*cl) + ":" + email}, {"Отмена", "u:" + email}},
	}))
}
