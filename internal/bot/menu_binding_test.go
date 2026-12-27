package bot

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func bindingChange(t *testing.T, b *Bot, change string) {
	t.Helper()
	res, err := b.store.DB().Exec(`UPDATE clients SET ` + change)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("expected one changed account: %d, %v", n, err)
	}
}

func bindingDuringAck(b *Bot, w *menuWire, change func()) {
	b.tr.client.Transport = botRoundTrip(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "/answerCallbackQuery") {
			change()
		}
		return w.RoundTrip(r)
	})
}

func bindingClick(t *testing.T, b *Bot, w *menuWire, label string) {
	t.Helper()
	b.handleCallback(t.Context(), "click", 999, 999, w.button(t, label))
}

func bindingNoSecret(t *testing.T, w *menuWire, start int) {
	t.Helper()
	for _, form := range w.forms[start:] {
		if strings.Contains(form.Get("text"), "https://") || strings.Contains(form.Get("reply_markup"), "QR-код") {
			t.Error("stale button returned a secret or a new subscription menu")
		}
	}
	if len(w.photo) != 0 {
		t.Error("stale button sent a photo")
	}
}

func TestBindingFreshButtons(t *testing.T) {
	b, w := setupMenu(t)
	if err := b.store.SetSetting("tg_bot_username", "test_bot"); err != nil {
		t.Fatal(err)
	}
	b.SetProvisionCreate(func(context.Context, string) error { return nil })
	b.handleMessage(t.Context(), 999, "/adduser")
	b.handleMessage(t.Context(), 999, "Case")
	bindingClick(t, b, w, "Пригласить")
	if !strings.Contains(w.forms[len(w.forms)-1].Get("text"), "https://t.me/test_bot?start=") {
		t.Fatal("missing fresh invitation")
	}
	bindingClick(t, b, w, "Карточка")
	bindingClick(t, b, w, "Ссылка")
	cl, err := b.store.GetClient("Case@xkit.local")
	if err != nil || cl == nil || !strings.Contains(w.forms[len(w.forms)-1].Get("text"), "/"+cl.SubID) {
		t.Fatal("wrong fresh link", err)
	}
	bindingClick(t, b, w, "QR-код")
	if len(w.photo) == 0 {
		t.Fatal("missing fresh QR")
	}
	if _, err := b.store.DB().Exec(`UPDATE clients SET expiry=1 WHERE tg_chat_id=555`); err != nil {
		t.Fatal(err)
	}
	start := len(w.forms)
	b.handleMessage(t.Context(), 555, "/sub")
	if len(w.forms) != start+1 || !strings.Contains(w.forms[start].Get("text"), "Подписка недоступна") {
		t.Fatal("expired linked client did not receive an explanation")
	}
}

func TestBindingPersonalDelivery(t *testing.T) {
	b, w := setupMenu(t)
	if err := b.store.UpsertClient(store.Client{Email: "another", UUID: "other", SubID: "second", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, button := range []string{"Подписка", "QR-код", "Как подключиться", "/sub", "/help"} {
		for _, when := range []string{"ack", "links", "retry"} {
			if strings.HasPrefix(button, "/") && when != "links" {
				continue
			}
			t.Run(button+"/"+when, func(t *testing.T) {
				setChat := func(email string) {
					if _, err := b.store.DB().Exec(`UPDATE clients SET tg_chat_id=CASE WHEN email=? THEN 555 ELSE 0 END`, email); err != nil {
						t.Fatal(err)
					}
				}
				setChat("client@example.org")
				b.tr.client.Transport = w
				b.SetControl(nil)
				w.photo = nil
				b.handleMessage(t.Context(), 555, "/start")
				changed, start := false, len(w.forms)
				change := func() { changed = true; setChat("another") }
				switch when {
				case "ack":
					bindingDuringAck(b, w, change)
				case "links":
					b.SetControl(&Control{HasLinks: func(string, string, string, string) bool { change(); return true }})
				case "retry":
					b.tr.client.Transport = botRoundTrip(func(r *http.Request) (*http.Response, error) {
						if !changed && !strings.HasSuffix(r.URL.Path, "/answerCallbackQuery") {
							change()
							return nil, context.DeadlineExceeded
						}
						return w.RoundTrip(r)
					})
				}
				if strings.HasPrefix(button, "/") {
					b.handleMessage(t.Context(), 555, button)
				} else {
					b.handleCallback(context.WithValue(t.Context(), editTarget{}, int64(17)), "cb", 555, 555, w.button(t, button))
				}
				if !changed {
					t.Fatal("change not exercised")
				}
				bindingNoSecret(t, w, start)
			})
		}
	}
}

func TestBindingAdminButtons(t *testing.T) {
	b, w := setupMenu(t)
	if err := b.store.SetSetting("tg_bot_username", "test_bot"); err != nil {
		t.Fatal(err)
	}
	b.SetProvisionCreate(func(context.Context, string) error { return nil })
	for _, tc := range []struct{ screen, button, when string }{
		{"list", "Sam", "before"}, {"list", "Sam", "ack"},
		{"card", "Ссылка", "before"}, {"card", "QR-код", "ack"}, {"card", "Пригласить", "before"},
		{"link", "QR-код", "before"}, {"link", "Карточка", "ack"},
		{"created", "QR-код", "before"}, {"created", "Пригласить", "ack"}, {"created", "Карточка", "before"},
		{"card", "Ссылка", "links"}, {"card", "QR-код", "links"},
		{"card", "QR-код", "owner"}, {"card", "Ссылка", "disabled"},
	} {
		t.Run(tc.screen+"/"+tc.button+"/"+tc.when, func(t *testing.T) {
			b.tr.client.Transport = w
			b.SetControl(nil)
			w.photo = nil
			if err := b.store.SetSetting("tg_admin", "999"); err != nil {
				t.Fatal(err)
			}
			if _, err := b.store.DB().Exec(`DELETE FROM clients`); err != nil {
				t.Fatal(err)
			}
			if tc.screen == "created" {
				b.handleMessage(t.Context(), 999, "/adduser")
				b.handleMessage(t.Context(), 999, "Sam")
			} else {
				if err := b.store.UpsertClient(store.Client{Email: "client@example.org", Name: "Sam", UUID: "original", SubID: "sub1", Enabled: true}); err != nil {
					t.Fatal(err)
				}
				b.handleMessage(t.Context(), 999, "/users")
				if tc.screen != "list" {
					bindingClick(t, b, w, "Sam")
				}
				if tc.screen == "link" {
					bindingClick(t, b, w, "Ссылка")
				}
			}
			key, start := w.button(t, tc.button), len(w.forms)
			changed := false
			change := func() {
				changed = true
				switch tc.when {
				case "owner":
					if err := b.store.SetSetting("tg_admin", "888"); err != nil {
						t.Fatal(err)
					}
				case "disabled":
					bindingChange(t, b, `enabled=0`)
				case "ack":
					bindingChange(t, b, `uuid='other'`)
				default:
					bindingChange(t, b, `sub_id='replacement'`)
				}
			}
			switch tc.when {
			case "before":
				change()
			case "ack":
				bindingDuringAck(b, w, change)
			default:
				b.SetControl(&Control{HasLinks: func(string, string, string, string) bool { change(); return true }})
			}
			b.handleCallback(t.Context(), "click", 999, 999, key)
			if !changed {
				t.Fatal("change not exercised")
			}
			bindingNoSecret(t, w, start)
			var token string
			if err := b.store.DB().QueryRow(`SELECT tg_claim_token FROM clients`).Scan(&token); err != nil || token != "" {
				t.Fatal("unexpected invitation", err)
			}
		})
	}
}
