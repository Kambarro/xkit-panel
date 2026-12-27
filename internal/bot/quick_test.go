package bot

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func quickBot(t *testing.T, email string) (*Bot, *store.Store) {
	t.Helper()
	b, st := newTestBot(t, email)
	b.tr.client = &http.Client{Transport: new(privacyRecorder)}
	return b, st
}

func TestQuickNameCreatesAndReturnsOwnSubscription(t *testing.T) {
	for _, name := range []string{"Admin", "a.b_+-1", strings.Repeat("a", 64-len("@xkit.local")), strings.Repeat("a", 62) + "@b"} {
		t.Run(name, func(t *testing.T) {
			b, st := quickBot(t, "")
			if err := st.UpsertNode(storeNode("n1", "NL", "nl.test")); err != nil {
				t.Fatal(err)
			}
			email := name
			if !strings.Contains(email, "@") {
				email += "@xkit.local"
			}
			calls := 0
			b.SetProvisionCreate(func(ctx context.Context, id string) error {
				calls++
				c, err := st.GetClient(id)
				if err != nil || id != email || c == nil || !c.Enabled || c.Name != name || c.Country != "any" || c.CountryCode != 0 || c.Expiry != 0 || c.QuotaBytes != 0 || st.ClientHWIDLimit(id) != 0 || len(c.UUID) != 36 || len(c.SubID) != 16 {
					t.Fatal("incorrect client at provisioning", err)
				}
				if _, source := st.EffectiveProtocols(id); source != "all" {
					t.Fatal("protocol set must stay dynamic", source)
				}
				return nil
			})
			b.addUserStart(t.Context(), 999)
			if state := b.states[999]; state == nil || state.Step != "email" || !strings.Contains(b.lastKB, "au:cancel") {
				t.Fatal("missing name prompt")
			}
			b.addUserEmail(t.Context(), 999, "  "+name+"  ")
			c, err := st.GetClient(email)
			if calls != 1 || err != nil || c == nil || b.states[999] != nil {
				t.Fatalf("one name should create immediately: calls=%d, state=%+v, err=%v", calls, b.states[999], err)
			}
			if !strings.Contains(b.lastText, "https://vpn.example.com/"+st.SubPrefix()+"/"+c.SubID) || strings.Contains(b.lastText, c.UUID) {
				t.Fatal("missing or incorrect subscription")
			}
			for _, cb := range []string{"qr:" + email, "i:" + email, "u:" + email} {
				if !strings.Contains(b.lastKB, cb) {
					t.Errorf("missing %s", cb)
				}
			}
		})
	}
}

func TestQuickCreateFailureDoesNotDiscloseOrReplace(t *testing.T) {
	b, st := quickBot(t, "taken@xkit.local")
	submit := func(name string) {
		b.addUserStart(t.Context(), 999)
		b.addUserEmail(t.Context(), 999, name)
		if strings.Contains(b.lastText, "https://") || strings.Contains(b.lastText, "private-error") || strings.Contains(b.lastKB, "qr:") || strings.Contains(b.lastKB, "i:") {
			t.Errorf("%q: subscription or secret disclosed", name)
		}
	}
	for _, name := range []string{" ", "неверное имя", "a<b", strings.Repeat("a", 65-len("@xkit.local"))} {
		submit(name)
		if s := b.states[999]; s == nil || s.Step != "email" {
			t.Fatal("bad input didn't stay at name step", name)
		}
	}
	submit("nohook")
	b.SetProvisionCreate(func(ctx context.Context, email string) error {
		if email != "failure@xkit.local" {
			t.Fatalf("unexpected provision %q", email)
		}
		return errors.New("private-error")
	})
	submit("failure")
	submit("taken")
	if !strings.Contains(b.lastText, "уже существует") {
		t.Errorf("no duplicate warning: %s", b.lastText)
	}
	if clients, err := st.AllClients(); err != nil || len(clients) != 1 || clients[0].SubID != "sub1" {
		t.Fatal("unexpected changes to users", err)
	}
	b.SetProvisionCreate(func(ctx context.Context, email string) error {
		_, err := st.DB().Exec(`UPDATE clients SET sub_id='replacement' WHERE email=?`, email)
		return err
	})
	submit("changed")
	if c, err := st.GetClient("changed@xkit.local"); err != nil || c == nil || c.SubID != "replacement" {
		t.Fatal("changed record lost", err)
	}
	if !strings.Contains(b.lastText, "не удалось") && !strings.Contains(b.lastText, "Не удалось") {
		t.Error("missing read-back failure warning")
	}
}

func TestQuickListIncludesDisabledAndSearch(t *testing.T) {
	b, st := quickBot(t, "alice@xkit.local")
	if err := st.UpsertClient(store.Client{Email: "other@xkit.local", Name: "Ольга", Enabled: false, SubID: "other"}); err != nil {
		t.Fatal(err)
	}
	b.usersList(t.Context(), 999)
	for _, s := range []string{"u:alice@xkit.local", "u:other@xkit.local", "⏸", "Ольга", "au:start", "quick:search", "m:main"} {
		if !strings.Contains(b.lastKB, s) {
			t.Error("not in list", s)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	b.usersList(ctx, 999)
	if !strings.Contains(b.lastText, "Не удалось") || strings.Contains(b.lastKB, "au:start") {
		t.Error("list failure reported as empty list or success")
	}
}

func TestQuickSearchByDisplayedNameAcrossPages(t *testing.T) {
	b, st := quickBot(t, "alice@xkit.local")
	for i := 0; i <= usersPerPage; i++ {
		id := string(rune('a' + i))
		if err := st.UpsertClient(store.Client{Email: id + "@xkit.local", Name: "Ольга: " + id, Enabled: false, SubID: id}); err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	b.quickAction(ctx, 999, "search")
	if s := b.states[999]; s == nil || s.Step != "quick_search" || !strings.Contains(b.lastKB, "m:users") {
		t.Fatal("no search prompt")
	}
	b.quickSearch(ctx, 999, " оЛьГа: ")
	if strings.Contains(b.lastKB, "u:alice@") || !strings.Contains(b.lastKB, "u:a@") || !strings.Contains(b.lastText, "1/2") || b.states[999] != nil {
		t.Fatal("wrong search results")
	}
	next := quickCallback(t, b, "quick:page:")
	b.quickAction(ctx, 999, strings.TrimPrefix(next, "quick:"))
	if strings.Contains(b.lastKB, "u:a@") || !strings.Contains(b.lastKB, "u:i@") || !strings.Contains(b.lastText, "2/2") || !strings.Contains(b.lastKB, "m:users") {
		t.Fatal("filter lost on next page")
	}
	b.quickAction(ctx, 999, "search")
	b.quickSearch(ctx, 999, "<x>")
	if strings.Contains(b.lastText, "<x>") || strings.Contains(b.lastKB, "u:") || !strings.Contains(b.lastKB, "quick:search") {
		t.Fatal("empty search should offer retry without leaking HTML")
	}
}

func quickCallback(t *testing.T, b *Bot, prefix string) string {
	t.Helper()
	var k struct {
		Rows [][]struct {
			Data string `json:"callback_data"`
		} `json:"inline_keyboard"`
	}
	if err := json.Unmarshal([]byte(b.lastKB), &k); err != nil {
		t.Fatal(err)
	}
	for _, row := range k.Rows {
		for _, btn := range row {
			if strings.HasPrefix(btn.Data, prefix) {
				return btn.Data
			}
		}
	}
	t.Fatal("missing callback", prefix)
	return ""
}

func TestQuickCardActionsAndInactiveSecrets(t *testing.T) {
	const email = "sam@xkit.local"
	b, st := quickBot(t, email)
	ctx := t.Context()
	if err := st.SetSetting("tg_bot_username", "xkit_test_bot"); err != nil {
		t.Fatal(err)
	}
	b.userCard(ctx, 999, email)
	for _, cb := range []string{"sub:" + email, "qr:" + email, "i:" + email, "quick:pause:", "e:" + email, "m:users"} {
		quickCallback(t, b, cb)
	}
	for _, cb := range []string{"t:", "del:", "q:", "dvc:", "cs:", "nt:", "un:"} {
		if strings.Contains(b.lastKB, `"callback_data":"`+cb) {
			t.Error("rare action", cb)
		}
	}
	b.userSubscription(ctx, 999, email)
	if !strings.Contains(b.lastText, "https://vpn.example.com/"+st.SubPrefix()+"/sub1") || !strings.Contains(b.lastKB, "qr:"+email) {
		t.Error("subscription link or QR missing")
	}
	for _, change := range []string{"enabled=0", "enabled=1,expiry=1", "expiry=0,quota_bytes=10,used_bytes=10"} {
		if _, err := st.DB().Exec(`UPDATE clients SET ` + change); err != nil {
			t.Fatal(err)
		}
		b.userCard(ctx, 999, email)
		if strings.Contains(b.lastKB, "sub:"+email) || strings.Contains(b.lastKB, "i:"+email) || strings.Contains(b.lastKB, "qr:"+email) || !strings.Contains(b.lastKB, "e:"+email) {
			t.Error("wrong blocked client actions", change)
		}
		b.userSubscription(ctx, 999, email)
		if strings.Contains(b.lastText, "sub1") {
			t.Error("inactive link disclosed", change)
		}
		b.inviteToBot(ctx, 999, email)
		var token string
		if err := st.DB().QueryRow(`SELECT tg_claim_token FROM clients`).Scan(&token); err != nil || token != "" || strings.Contains(b.lastText, "https://t.me/") {
			t.Error("inactive invitation", change, err)
		}
	}
	if _, err := st.DB().Exec(`UPDATE clients SET quota_bytes=0,tg_chat_id=123`); err != nil {
		t.Fatal(err)
	}
	b.userCard(ctx, 999, email)
	if strings.Contains(b.lastKB, "i:"+email) || strings.Contains(b.lastKB, "un:"+email) || !strings.Contains(b.lastText, "привязан") {
		t.Fatal("wrong linked client actions")
	}
}

func TestQuickNoInvalidSubscriptionURL(t *testing.T) {
	b, st := quickBot(t, "alice@xkit.local")
	for _, domain := range []string{"", "vpn.example.com#frag", "bad/path", "user@invalid.test"} {
		b.domain = domain
		b.userSubscription(t.Context(), 999, "alice@xkit.local")
		if strings.Contains(b.lastText, "https://") || strings.Contains(b.lastKB, "qr:") {
			t.Error("malformed URL", domain)
		}
	}
	b.domain = "vpn.example.com"
	if err := st.SetSetting("sub_prefix", "bad?query"); err != nil {
		t.Fatal(err)
	}
	b.SetProvisionCreate(func(context.Context, string) error { return nil })
	b.addUserStart(t.Context(), 999)
	b.addUserEmail(t.Context(), 999, "badlink")
	if strings.Contains(b.lastText, "https://") || strings.Contains(b.lastKB, "qr:") || !strings.Contains(b.lastText, "⚠️") {
		t.Fatal("malformed subscription reported as success")
	}
}

func quickPress(t *testing.T, b *Bot, prefix string) string {
	t.Helper()
	cb := strings.TrimPrefix(quickCallback(t, b, "quick:"+prefix+":"), "quick:")
	b.quickAction(t.Context(), 999, cb)
	return cb
}

func TestQuickPauseAndEnableRequireSpecificConfirmation(t *testing.T) {
	const email = "sam@xkit.local"
	b, st := quickBot(t, email)
	if err := st.IssueTelegramClaim(email, GenerateClaimToken()); err != nil {
		t.Fatal(err)
	}
	var revoked, created int
	check := func(enabled bool) {
		t.Helper()
		cl, err := st.GetClient(email)
		if err != nil || cl == nil || cl.Enabled != enabled {
			t.Fatalf("want enabled=%v, err=%v", enabled, err)
		}
	}
	b.SetProvisionDelete(func(ctx context.Context, id string) error {
		check(true)
		if id != email {
			t.Fatal(id)
		}
		revoked++
		return nil
	})
	b.SetProvisionCreate(func(ctx context.Context, id string) error {
		check(true)
		if id != email {
			t.Fatal(id)
		}
		created++
		return nil
	})
	b.userCard(t.Context(), 999, email)
	quickPress(t, b, "pause")
	check(true)
	if revoked != 0 || !strings.Contains(b.lastText, "sam") || !strings.Contains(b.lastKB, "u:"+email) {
		t.Fatal("wrong confirmation prompt")
	}
	pause := quickPress(t, b, "confirm_pause")
	check(false)
	var token string
	if err := st.DB().QueryRow(`SELECT tg_claim_token FROM clients`).Scan(&token); err != nil || token != "" {
		t.Fatal("pending invitation survived pause", err)
	}
	b.quickAction(t.Context(), 999, pause)
	check(false)
	b.userCard(t.Context(), 999, email)
	quickPress(t, b, "enable")
	check(false)
	if created != 0 {
		t.Fatal("enabled before confirmation")
	}
	quickPress(t, b, "confirm_enable")
	check(true)
	if revoked != 1 || created != 1 {
		t.Fatal(revoked, created)
	}
	quickPress(t, b, "pause")
	if _, err := st.DB().Exec(`UPDATE clients SET sub_id='replacement'`); err != nil {
		t.Fatal(err)
	}
	quickPress(t, b, "confirm_pause")
	check(true)
	if revoked != 1 {
		t.Fatal("stale confirmation applied to a different subscription")
	}
}

func TestQuickToggleFailureAndAccessLimits(t *testing.T) {
	const email = "sam@xkit.local"
	b, st := quickBot(t, email)
	b.toggleClientAdmin(t.Context(), 999, email)
	if c, err := st.GetClient(email); err != nil || c == nil || !c.Enabled {
		t.Error("paused without a revoke hook", err)
	}
	set := func(change string) {
		t.Helper()
		if _, err := st.DB().Exec(`UPDATE clients SET enabled=0,` + change); err != nil {
			t.Fatal(err)
		}
	}
	calls := 0
	b.SetProvisionCreate(func(ctx context.Context, id string) error {
		calls++
		if c, err := st.GetClient(id); err != nil || c == nil || !c.Enabled {
			t.Error("HY2 would omit client", err)
		}
		return errors.New("private-error")
	})
	for _, change := range []string{"expiry=1", "expiry=0,quota_bytes=1,used_bytes=1", "quota_bytes=0"} {
		set(change)
		b.toggleClientAdmin(t.Context(), 999, email)
		if c, err := st.GetClient(email); err != nil || c == nil || c.Enabled || strings.Contains(b.lastText, "private-error") {
			t.Error("bad failure handling", change, err)
		}
	}
	if calls != 1 {
		t.Error("enabled with expired subscription or exhausted quota", calls)
	}
}

func TestQuickRenewAddsDaysWithoutActivating(t *testing.T) {
	const email = "sam@xkit.local"
	b, st := quickBot(t, email)
	ctx := t.Context()
	future := time.Now().AddDate(0, 0, 45).Unix()
	if _, err := st.DB().Exec(`UPDATE clients SET enabled=0,expiry=?,used_bytes=42,quota_bytes=100`, future); err != nil {
		t.Fatal(err)
	}
	b.SetProvisionCreate(func(context.Context, string) error { t.Fatal("renewal provisioned a paused user"); return nil })
	b.clientExpiryMenu(ctx, 999, email)
	for _, cb := range []string{"ed:" + email + ":30", "ed:" + email + ":0", "ei:" + email, "u:" + email} {
		quickCallback(t, b, cb)
	}
	check := func(days int) {
		t.Helper()
		c, err := st.GetClient(email)
		if err != nil || c == nil || c.Enabled || c.Expiry != time.Unix(future, 0).AddDate(0, 0, days).Unix() || c.UsedBytes != 42 || c.QuotaBytes != 100 {
			t.Fatal("wrong renewal result", days, err)
		}
	}
	for _, v := range []string{"abc", "-1", "3651", ""} {
		b.clientExpirySet(ctx, 999, email, v)
		check(0)
	}
	b.clientExpirySet(ctx, 999, email, "30")
	check(30)
	b.clientExpiryPrompt(ctx, 999, email)
	if s := b.states[999]; s == nil || s.Step != "client_expiry" || !strings.Contains(b.lastKB, "u:"+email) {
		t.Fatal("missing expiry input or cancel")
	}
	b.applyClientExpiry(ctx, 999, email, "7")
	check(37)
	if b.states[999] != nil || !strings.Contains(b.lastText, "приостановлен") || !strings.Contains(b.lastKB, "quick:enable:") {
		t.Fatal("expected paused user card")
	}
}

func TestQuickBackCancelsInput(t *testing.T) {
	b, _ := quickBot(t, "alice@xkit.local")
	b.clientExpiryPrompt(t.Context(), 999, "alice@xkit.local")
	b.userCard(t.Context(), 999, "alice@xkit.local")
	if b.states[999] != nil {
		t.Error("back to card left numeric input active")
	}
	b.addUserStart(t.Context(), 999)
	b.usersList(t.Context(), 999)
	if b.states[999] != nil {
		t.Error("list left create prompt active")
	}
}

func TestQuickEmptyListAfterLastPageDisappears(t *testing.T) {
	b, _ := quickBot(t, "")
	b.usersListPage(t.Context(), 999, 1)
	if !strings.Contains(b.lastKB, "au:start") || strings.Contains(b.lastKB, "ul:") {
		t.Fatal("wrong empty list navigation")
	}
}

// Для внешнего теста с clientsapi: сам пакет clientsapi уже импортирует bot.
func QuickCreateForTest(t *testing.T, st *store.Store, provision func(context.Context, string) error, name string) string {
	t.Helper()
	b := New("faketoken", 999, st, "vpn.example.com")
	b.tr.client = &http.Client{Transport: new(privacyRecorder)}
	b.SetProvisionCreate(provision)
	b.addUserStart(t.Context(), 999)
	b.addUserEmail(t.Context(), 999, name)
	return b.lastText
}
