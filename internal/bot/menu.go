package bot

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/logx"
	"github.com/kambarro/xkit-panel/internal/store"
)

// Only bot-created private-chat keyboards can execute actions. Telegram limits
// callback_data to 64 bytes; account names and plan revisions stay local.
type menuFrame struct {
	until   time.Time
	buttons map[string]string
	shown   map[string]clientRef
	linked  clientRef
}

type clientRef struct {
	email, stamp string
	expiry       int64
}

func refFor(cl store.Client) clientRef {
	return clientRef{email: cl.Email, stamp: quickStamp(cl), expiry: cl.Expiry}
}

type clientTarget struct{}

func (ref clientRef) matches(cl store.Client) bool {
	return ref.email == cl.Email && ref.stamp == quickStamp(cl)
}

func matchesTarget(ctx context.Context, cl store.Client) bool {
	ref, bound := ctx.Value(clientTarget{}).(clientRef)
	return !bound || ref.matches(cl)
}

// Keep the original account across the acknowledgement, locks and QR fallback.
func (b *Bot) menuClient(ctx context.Context, email string) *store.Client {
	cl, err := b.store.GetClient(email)
	if err != nil || cl == nil || !matchesTarget(ctx, *cl) {
		return nil
	}
	return cl
}

type editTarget struct{}
type telegramPeer struct {
	ID   int64  `json:"id"`
	Type string `json:"type"`
}
type telegramMessage struct {
	ID   int64        `json:"message_id"`
	Chat telegramPeer `json:"chat"`
	From telegramPeer `json:"from"`
	Text string       `json:"text"`
}

func (p telegramPeer) private(sender int64) bool {
	return p.Type == "private" && sender > 0 && sender == p.ID
}

// The saved owner may change while a previous bot instance is shutting down.
func (b *Bot) owner(chat int64) bool {
	if chat <= 0 || chat != b.adminID || b.store == nil {
		return false
	}
	id := strconv.FormatInt(chat, 10)
	saved, err := b.store.GetSettingChecked("tg_admin", id)
	return err == nil && saved == id
}

type menuButton struct {
	Text string `json:"text"`
	Data string `json:"callback_data"`
}
type inlineMenu struct {
	Rows [][]menuButton `json:"inline_keyboard"`
}

func (b *Bot) encodeMenu(ctx context.Context, chat int64, raw string, shown []store.Client) string {
	var k inlineMenu
	if json.Unmarshal([]byte(raw), &k) != nil {
		return ""
	}
	admin := b.owner(chat)
	var linked *store.Client
	if raw == mainMenu() && admin {
		if linked = b.linkedClient(chat); linked != nil {
			k.Rows = append(k.Rows, []menuButton{{"👤 Моя подписка", "cl:menu"}})
		}
	}
	if raw == clientMenuKB() && admin {
		k.Rows = append(k.Rows, []menuButton{{"⚙ Управление", "m:main"}})
	}
	frame := menuFrame{until: time.Now().Add(30 * time.Minute), buttons: make(map[string]string)}
	if len(shown) > 0 {
		frame.shown = make(map[string]clientRef, len(shown))
		for _, cl := range shown {
			frame.shown[cl.Email] = refFor(cl)
		}
	}
	for _, row := range k.Rows {
		for i := range row {
			action := row[i].Data
			if strings.HasPrefix(action, "cl:") {
				if linked == nil {
					linked = b.linkedClient(chat)
					if linked == nil || !matchesTarget(ctx, *linked) {
						return ""
					}
				}
				if frame.linked.stamp == "" {
					frame.linked = refFor(*linked)
				}
			} else if !admin {
				return ""
			} else if strings.HasPrefix(action, "u:") && len(shown) == 0 {
				// Back buttons on prompts and errors have no client list of their own.
				email := strings.TrimPrefix(action, "u:")
				if ref, ok := ctx.Value(clientTarget{}).(clientRef); ok && ref.email == email {
					frame.shown = map[string]clientRef{email: ref}
				} else if cl := b.menuClient(ctx, email); cl != nil {
					frame.shown = map[string]clientRef{email: refFor(*cl)}
				}
			}
			key := rand.Text()
			frame.buttons[key] = action
			row[i].Data = key
		}
	}
	out, err := json.Marshal(k)
	if err != nil {
		return ""
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.menus == nil {
		b.menus = make(map[int64]menuFrame)
	}
	if len(b.menus) >= 4096 {
		now := time.Now()
		for id, f := range b.menus {
			if now.After(f.until) {
				delete(b.menus, id)
			}
		}
		if len(b.menus) >= 4096 {
			for id := range b.menus {
				if id != b.adminID {
					delete(b.menus, id)
					break
				}
			}
		}
	}
	b.menus[chat] = frame
	return string(out)
}

func (b *Bot) takeAction(chat int64, key string) (string, menuFrame) {
	b.mu.Lock()
	frame := b.menus[chat]
	action := frame.buttons[key]
	// Consume the whole screen, including other alternatives and confirmations.
	if action != "" {
		delete(b.menus, chat)
	}
	b.mu.Unlock()
	if action == "" || time.Now().After(frame.until) {
		return "", menuFrame{}
	}
	if strings.HasPrefix(action, "cl:") {
		if cl := b.linkedClient(chat); cl == nil || !frame.linked.matches(*cl) {
			return "", menuFrame{}
		}
	} else if !b.owner(chat) {
		return "", menuFrame{}
	}
	return action, frame
}

func (b *Bot) sendMessage(ctx context.Context, chat int64, text, keyboard string, shown ...store.Client) {
	if chat <= 0 {
		return
	}
	b.mu.Lock()
	b.lastText, b.lastKB = text, keyboard
	b.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	params := url.Values{"chat_id": {strconv.FormatInt(chat, 10)}, "text": {text}, "parse_mode": {"HTML"}, "disable_web_page_preview": {"true"}}
	if keyboard != "" {
		wire := b.encodeMenu(ctx, chat, keyboard, shown)
		if wire == "" {
			return
		}
		params.Set("reply_markup", wire)
		if id, ok := ctx.Value(editTarget{}).(int64); ok && id > 0 {
			params.Set("message_id", strconv.FormatInt(id, 10))
			if _, err := b.api(ctx, "editMessageText", params); err == nil || ctx.Err() != nil {
				return
			}
			// A deleted or non-editable message is not a reason to repeat an operation.
			params.Del("message_id")
		}
	}
	if _, err := b.api(ctx, "sendMessage", params); err != nil {
		logx.Component("bot").Warn("не удалось доставить сообщение")
	}
}
