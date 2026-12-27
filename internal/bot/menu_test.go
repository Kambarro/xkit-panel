package bot

import (
	"context"
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/store"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Offline Bot API at the transport boundary. No credentials or external calls.
type menuWire struct {
	ack     string
	updates string
	calls   []string
	forms   []url.Values
	photo   []byte
}

func (w *menuWire) RoundTrip(req *http.Request) (*http.Response, error) {
	method := filepath.Base(req.URL.Path)
	payload := `true`
	if method == "getUpdates" {
		payload = w.updates
	} else if method == "answerCallbackQuery" {
		if err := req.ParseForm(); err != nil {
			return nil, err
		}
		w.ack = req.Form.Get("text")
	} else {
		if method == "sendPhoto" {
			if err := req.ParseMultipartForm(1 << 20); err != nil {
				return nil, err
			}
			f, _, err := req.FormFile("photo")
			if err != nil {
				return nil, err
			}
			defer f.Close()
			w.photo, err = io.ReadAll(f)
			if err != nil {
				return nil, err
			}
		} else if err := req.ParseForm(); err != nil {
			return nil, err
		}
		w.calls = append(w.calls, method)
		w.forms = append(w.forms, req.Form)
		payload = `{"message_id":17}`
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true,"result":` + payload + `}`))}, nil
}
func setupMenu(t *testing.T) (*Bot, *menuWire) {
	t.Helper()
	b, s := newTestBot(t, "client@example.org")
	w := new(menuWire)
	b.tr.client = &http.Client{Transport: w}
	if _, err := s.DB().Exec(`UPDATE clients SET tg_chat_id=555,name='<Sam>',expiry=?`, time.Now().Unix()+1800); err != nil {
		t.Fatal(err)
	}
	return b, w
}
func (w *menuWire) button(t *testing.T, part string) string {
	t.Helper()
	if len(w.forms) == 0 {
		t.Fatal("reply expected")
	}
	var menu struct {
		Rows [][]struct {
			Text string
			Data string `json:"callback_data"`
		} `json:"inline_keyboard"`
	}
	if err := json.Unmarshal([]byte(w.forms[len(w.forms)-1].Get("reply_markup")), &menu); err != nil {
		t.Fatal(err)
	}
	for _, row := range menu.Rows {
		for _, btn := range row {
			if strings.Contains(btn.Text, part) {
				return btn.Data
			}
		}
	}
	t.Fatal("missing button", part)
	return ""
}
func TestMenuPrivateOnly(t *testing.T) {
	b, w := setupMenu(t)
	w.updates = `[{"update_id":1,"message":{"from":{"id":556},"chat":{"id":999,"type":"private"},"text":"/users"}},{"update_id":2,"callback_query":{"id":"a","from":{"id":999},"message":{"chat":{"id":-20,"type":"supergroup"}},"data":"m:users"}},{"update_id":3,"message":{"chat":{"id":555,"type":"private"},"text":"/sub"}}]`
	if err := b.pollOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(w.calls) != 0 {
		t.Fatal("non-private or mismatched updates produced a reply")
	}
}
func TestMenuInvitationDoesNotCrossAccounts(t *testing.T) {
	b, _ := setupMenu(t)
	st := b.store
	if err := st.UpsertClient(store.Client{Email: "other", UUID: "second", SubID: "other", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	token := GenerateClaimToken()
	if err := st.IssueTelegramClaim("other", token); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.RedeemTelegramClaim(555, token); err == nil {
		t.Fatal("second subscription bound to same chat")
	}
	if _, _, err := st.RedeemTelegramClaim(777, token); err != nil {
		t.Fatal("valid invitation consumed on conflict")
	}
}
func TestMenuClientParity(t *testing.T) {
	b, w := setupMenu(t)
	b.handleMessage(t.Context(), 555, "/start")
	f := w.forms[0]
	if !strings.Contains(f.Get("text"), "&lt;Sam&gt;") || strings.Contains(f.Get("text"), "истёк") || !strings.Contains(f.Get("text"), "Трафик") {
		t.Fatal("start must show escaped account and valid sub-day expiry")
	}
	if strings.Contains(f.Get("reply_markup"), "Устройства") || strings.Contains(f.Get("reply_markup"), "Управление") {
		t.Fatal("unexpected controls")
	}
	b.handleMessage(t.Context(), 555, "/sub")
	if !strings.Contains(b.lastText, "/sub1") || !strings.Contains(b.lastText, "INCY") {
		t.Fatal("subscription")
	}
}

func TestMenuButtonScopeAndEdit(t *testing.T) {
	b, w := setupMenu(t)
	ctx := t.Context()
	b.handleMessage(ctx, 555, "/start")
	data := w.button(t, "Страна")
	if len(data) > 64 || strings.Contains(data, "cl:") {
		t.Fatal("raw callback data")
	}
	w.updates = `[{"update_id":1,"callback_query":{"id":"a","from":{"id":999},"message":{"message_id":17,"chat":{"id":999,"type":"private"}},"data":"` + data + `"}},{"update_id":2,"callback_query":{"id":"b","from":{"id":555},"message":{"message_id":17,"chat":{"id":555,"type":"private"}},"data":"` + data + `"}}]`
	if err := b.pollOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(w.calls) != 2 || w.calls[1] != "editMessageText" || w.forms[1].Get("message_id") != "17" {
		t.Fatal(w.calls)
	}
	b.handleCallback(ctx, "c", 555, 555, data)
	if len(w.calls) != 2 {
		t.Fatal("replay")
	}
	next := w.button(t, "Страна")
	if _, err := b.store.DB().Exec(`UPDATE clients SET enabled=0`); err != nil {
		t.Fatal(err)
	}
	b.handleCallback(ctx, "d", 555, 555, next)
	if len(w.calls) != 2 {
		t.Fatal("stale link after revoke")
	}
}
func TestMenuPrivateQR(t *testing.T) {
	b, w := setupMenu(t)
	ctx := t.Context()
	b.handleMessage(ctx, 555, "/start")
	data := w.button(t, "QR")
	b.handleCallback(ctx, "c", 555, 555, data)
	if len(w.photo) < 256 || !strings.HasPrefix(string(w.photo), "\x89PNG") || w.forms[1].Get("chat_id") != "555" {
		t.Fatal("missing private QR")
	}
	if strings.Contains(w.forms[0].Get("reply_markup"), "sub1") {
		t.Fatal("credential in callback")
	}
}
func TestMenuOwnerAndPersonal(t *testing.T) {
	b, w := setupMenu(t)
	ctx := t.Context()
	b.adminID = 555
	b.handleMessage(ctx, 555, "/menu")
	data := w.button(t, "Моя подписка")
	b.handleCallback(ctx, "a", 555, 555, data)
	next := w.button(t, "Управление")
	if err := b.store.SetSetting("tg_admin", "888"); err != nil {
		t.Fatal(err)
	}
	b.handleCallback(ctx, "b", 555, 555, next)
	if len(w.calls) != 2 {
		t.Fatal("revoked admin action")
	}
}
func TestMenuApplyFailure(t *testing.T) {
	b, _ := setupMenu(t)
	st := b.store
	ctx := t.Context()
	if _, err := st.DB().Exec(`UPDATE clients SET country='NL',country_code=5`); err != nil {
		t.Fatal(err)
	}
	b.SetCountryChange(func(context.Context, string, string) error { return context.DeadlineExceeded })
	b.clientCountrySet(ctx, 555, "any")
	c, err := st.GetClient("client@example.org")
	if err != nil || c.Country != "NL" || strings.Contains(b.lastText, "✅") {
		t.Errorf("unconfirmed country reported or committed")
	}
	b.SetRulesSync(func(context.Context, string, int) error { return context.DeadlineExceeded })
	b.clientAdsBlockSet(ctx, 555, 1)
	if strings.Contains(b.lastText, "✅") || st.AdsBlock(c.Email) != 1 {
		t.Errorf("failed sync must not report applied")
	}
	b.clientAdsBlockSet(ctx, 555, 2)
	if st.AdsBlock(c.Email) != 1 {
		t.Errorf("cooldown not shared with subscription")
	}
}
func TestMenuLegacyActionsRejected(t *testing.T) {
	b, w := setupMenu(t)
	ctx := t.Context()
	b.handleCallback(ctx, "old", 999, 999, "yes:client@example.org")
	b.handleCallback(ctx, "old", 555, 555, "cl:dev")
	if len(w.calls) != 0 {
		t.Fatal("raw callback accepted")
	}
	if c, err := b.store.GetClient("client@example.org"); err != nil || c == nil {
		t.Fatal("old delete button changed access")
	}
}
func TestMenuStaleHintAndRoleSwitch(t *testing.T) {
	b, w := setupMenu(t)
	ctx := t.Context()
	b.handleMessage(ctx, 555, "/start")
	data := w.button(t, "Страна")
	b.handleMessage(ctx, 555, "/menu")
	b.handleCallback(ctx, "old", 555, 555, data)
	if !strings.Contains(w.ack, "/menu") {
		t.Fatal("expired keyboard should explain how to refresh")
	}
	fresh := w.button(t, "Страна")
	b.handleCallback(ctx, "new", 555, 555, fresh)
	if w.ack != "" || len(w.calls) != 3 {
		t.Fatal("stale key invalidated fresh one")
	}
}
func TestMenuForeignRoleHasNoCallback(t *testing.T) {
	b, w := setupMenu(t)
	b.handleMessage(t.Context(), 999, "/menu")
	token := w.button(t, "Пользователи")
	b.handleCallback(t.Context(), "wrong", 555, 999, token)
	b.handleCallback(t.Context(), "other", 555, 555, token)
	if len(w.calls) != 1 {
		t.Fatal("wrong actor was able to use owner menu")
	}
	b.handleCallback(t.Context(), "valid", 999, 999, token)
	if len(w.calls) != 2 {
		t.Fatal("owner action consumed by visitor")
	}
}
