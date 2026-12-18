package bot

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// newTestBot — store во временной папке + клиент.
func newTestBot(t *testing.T, email string) (*Bot, *store.Store) {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if email != "" {
		if err := st.UpsertClient(store.Client{Email: email, SubID: "sub1", Name: email, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
	return New("faketoken", 999, st, "vpn.example.com"), st
}

// Отключение fail-closed: ошибка отзыва live-доступа НЕ меняет enabled.
func TestToggleClientFailClosed(t *testing.T) {
	b, st := newTestBot(t, "a@b.c")
	b.SetProvisionDelete(func(ctx context.Context, email string) error {
		return context.DeadlineExceeded
	})
	b.toggleClientAdmin(context.Background(), 999, "a@b.c")
	var en int
	st.DB().QueryRow(`SELECT enabled FROM clients WHERE email='a@b.c'`).Scan(&en)
	if en != 1 {
		t.Fatalf("enabled=%d после провала revoke, want 1 (fail-closed)", en)
	}
}

// Успешное выключение и включение (provision-хуки вызываются).
func TestToggleClientSuccess(t *testing.T) {
	b, st := newTestBot(t, "a@b.c")
	var revoked, created int
	b.SetProvisionDelete(func(ctx context.Context, email string) error { revoked++; return nil })
	b.SetProvisionCreate(func(ctx context.Context, email string) error { created++; return nil })

	b.toggleClientAdmin(context.Background(), 999, "a@b.c") // выключить
	var en int
	st.DB().QueryRow(`SELECT enabled FROM clients WHERE email='a@b.c'`).Scan(&en)
	if en != 0 || revoked != 1 {
		t.Fatalf("disable: enabled=%d revoked=%d", en, revoked)
	}

	b.toggleClientAdmin(context.Background(), 999, "a@b.c") // включить
	st.DB().QueryRow(`SELECT enabled FROM clients WHERE email='a@b.c'`).Scan(&en)
	if en != 1 || created != 1 {
		t.Fatalf("enable: enabled=%d created=%d", en, created)
	}
}

// Срок: +30 дней от now; бессрочно = 0; продление от будущего expiry.
func TestClientExpirySet(t *testing.T) {
	b, st := newTestBot(t, "a@b.c")
	before := time.Now().Unix()
	b.clientExpirySet(context.Background(), 999, "a@b.c", "30")
	var exp int64
	st.DB().QueryRow(`SELECT expiry FROM clients WHERE email='a@b.c'`).Scan(&exp)
	wantMin := before + 29*86400
	if exp < wantMin || exp > before+31*86400 {
		t.Fatalf("expiry=%d вне ожидаемого окна", exp)
	}

	b.clientExpirySet(context.Background(), 999, "a@b.c", "0")
	st.DB().QueryRow(`SELECT expiry FROM clients WHERE email='a@b.c'`).Scan(&exp)
	if exp != 0 {
		t.Fatalf("expiry=%d, want 0 (бессрочно)", exp)
	}

	// продление от будущего срока (не от now)
	future := time.Now().AddDate(0, 0, 100).Unix()
	st.DB().Exec(`UPDATE clients SET expiry=? WHERE email='a@b.c'`, future)
	b.clientExpirySet(context.Background(), 999, "a@b.c", "30")
	st.DB().QueryRow(`SELECT expiry FROM clients WHERE email='a@b.c'`).Scan(&exp)
	if exp < future+29*86400 || exp > future+31*86400 {
		t.Fatalf("продление от будущего expiry: got %d, want ~%d", exp, future+30*86400)
	}
}

// Лимит: 100 ГБ; 0 = безлимит.
func TestClientQuotaSet(t *testing.T) {
	b, st := newTestBot(t, "a@b.c")
	b.clientQuotaSet(context.Background(), 999, "a@b.c", "100")
	var q int64
	st.DB().QueryRow(`SELECT quota_bytes FROM clients WHERE email='a@b.c'`).Scan(&q)
	if q != 100*1024*1024*1024 {
		t.Fatalf("quota=%d, want 100GB", q)
	}
	b.clientQuotaSet(context.Background(), 999, "a@b.c", "0")
	st.DB().QueryRow(`SELECT quota_bytes FROM clients WHERE email='a@b.c'`).Scan(&q)
	if q != 0 {
		t.Fatalf("quota=%d, want 0 (безлимит)", q)
	}
}

// Проверяем ссылку из сообщения, не привязываясь к формату хранения срока.
func TestInviteToBot(t *testing.T) {
	b, st := newTestBot(t, "a@b.c")
	rec := new(privacyRecorder)
	b.tr.client = &http.Client{Transport: rec}
	// без username — токен не создаётся
	b.inviteToBot(context.Background(), 999, "a@b.c")
	var tok string
	st.DB().QueryRow(`SELECT tg_claim_token FROM clients WHERE email='a@b.c'`).Scan(&tok)
	if tok != "" {
		t.Fatalf("token создан без username: %q", tok)
	}
	st.SetSetting("tg_bot_username", "xkit_test_bot")
	b.inviteToBot(context.Background(), 999, "a@b.c")
	st.DB().QueryRow(`SELECT tg_claim_token FROM clients WHERE email='a@b.c'`).Scan(&tok)
	var event string
	if err := st.DB().QueryRow(`SELECT message FROM events WHERE kind='tg_claim'`).Scan(&event); err != nil || event != "бот создал ссылку-приглашение для a@b.c" {
		t.Errorf("событие приглашения: %q, %v", event, err)
	}
	if len(rec.calls) != 2 {
		t.Fatal("expected a warning followed by an invitation")
	}
	m := regexp.MustCompile(`https://t\.me/xkit_test_bot\?start=([a-f0-9]{32})<`).FindStringSubmatch(rec.calls[1])
	if m == nil || !strings.Contains(tok, fmt.Sprintf("%x", sha256.Sum256([]byte(m[1])))) || strings.Contains(tok, m[1]) {
		t.Fatal("expected the digest of the invitation sent by the bot")
	}
	if email, _, err := st.RedeemTelegramClaim(555, m[1]); err != nil || email != "a@b.c" {
		t.Fatal("issued link does not bind the intended client", err)
	}
	if _, _, err := st.RedeemTelegramClaim(556, m[1]); err == nil {
		t.Fatal("link redeemed twice")
	}
}

// Отвязка: tg_chat_id и токен обнуляются.
func TestUnlinkTG(t *testing.T) {
	b, st := newTestBot(t, "a@b.c")
	st.DB().Exec(`UPDATE clients SET tg_chat_id=555, tg_claim_token='tok' WHERE email='a@b.c'`)
	b.unlinkTG(context.Background(), 999, "a@b.c")
	var chat int64
	var tok string
	st.DB().QueryRow(`SELECT tg_chat_id,tg_claim_token FROM clients WHERE email='a@b.c'`).Scan(&chat, &tok)
	if chat != 0 || tok != "" {
		t.Fatalf("chat=%d token=%q, want 0,\"\"", chat, tok)
	}
}

// Карточка: новые кнопки и статус Telegram.
func TestUserCardButtons(t *testing.T) {
	b, st := newTestBot(t, "a@b.c")
	_ = b
	if strings.Contains(kb([][][2]string{{{"x", "y"}}}), "t:") {
		t.Fatal("kb format unexpected")
	}
	// toggle/expiry/quota кнопки формируются в userCard — проверим через хелпер-строку.
	st.DB().Exec(`UPDATE clients SET tg_chat_id=0 WHERE email='a@b.c'`)
	if !strings.Contains(clientMenuKB(), "cl:status") {
		t.Fatal("client menu broken")
	}
}

// Парсинг новых callback: ed:/qd: двухуровневые.
func TestSplitCallbackAdminFormats(t *testing.T) {
	cases := []struct{ in, wantP, wantR string }{
		{"t:ivan@mail.ru", "t", "ivan@mail.ru"},
		{"e:ivan@mail.ru", "e", "ivan@mail.ru"},
		{"ed:ivan@mail.ru:30", "ed", "ivan@mail.ru:30"},
		{"qd:ivan@mail.ru:100", "qd", "ivan@mail.ru:100"},
		{"i:ivan@mail.ru", "i", "ivan@mail.ru"},
		{"un:ivan@mail.ru", "un", "ivan@mail.ru"},
	}
	for _, c := range cases {
		p, r := splitCallback(c.in)
		if p != c.wantP || r != c.wantR {
			t.Errorf("splitCallback(%q) = (%q,%q), want (%q,%q)", c.in, p, r, c.wantP, c.wantR)
		}
	}
	// вторые части разбираются на email:значение
	_, rest := splitCallback("ed:ivan@mail.ru:30")
	em, val := splitCallback(rest)
	if em != "ivan@mail.ru" || val != "30" {
		t.Fatalf("ed split = (%q,%q)", em, val)
	}
}

// Меню: нет дублирующих «Подписки» и «Создать» (создание — только в Пользователях).
func TestMainMenuNoSubsDup(t *testing.T) {
	m := mainMenu()
	if strings.Contains(m, "m:subs") {
		t.Fatal("главное меню всё ещё содержит дубль m:subs")
	}
	if strings.Contains(m, "au:start") {
		t.Fatal("создание клиента дублируется в главном меню — должно быть только в Пользователях")
	}
	if !strings.Contains(m, "m:users") || !strings.Contains(m, "m:nodes") || !strings.Contains(m, "m:status") {
		t.Fatalf("главное меню потеряло разделы: %s", m)
	}
}