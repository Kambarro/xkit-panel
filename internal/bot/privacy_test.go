package bot

import (
	"fmt"
	"github.com/kambarro/xkit-panel/internal/store"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type privacyRecorder struct {
	sync.Mutex
	calls []string
}

func (c *privacyRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	c.Lock()
	defer c.Unlock()
	c.calls = append(c.calls, filepath.Base(r.URL.Path)+":"+r.Form.Get("scope")+":"+r.Form.Get("commands")+":"+r.Form.Get("text"))
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true,"result":true}`))}, nil
}
func TestPrivacyCommands(t *testing.T) {
	b, _ := newTestBot(t, "a@b.c")
	rec := new(privacyRecorder)
	b.tr.client = &http.Client{Transport: rec}
	b.setCommands(t.Context())
	for _, scope := range []string{"default", "all_private_chats", "all_group_chats", "all_chat_administrators"} {
		if !strings.Contains(strings.Join(rec.calls, "\n"), `deleteMyCommands:{"type":"`+scope+`"}`) {
			t.Errorf("not cleared %s", scope)
		}
	}
	for _, call := range rec.calls {
		if strings.HasPrefix(call, "setMyCommands:") && !strings.Contains(call, fmt.Sprintf(`"chat_id":%d`, b.adminID)) {
			t.Error("public commands")
		}
	}
	rec.calls = nil
	for _, msg := range []string{"/start", "/help", "/start bad", "/start " + GenerateClaimToken()} {
		b.handleMessage(t.Context(), 555, msg)
	}
	if len(rec.calls) != 0 {
		t.Fatal("answered stranger", len(rec.calls))
	}
}
func TestPrivacyClaimRace(t *testing.T) {
	b, st := newTestBot(t, "a@b.c")
	rec := new(privacyRecorder)
	b.tr.client = &http.Client{Transport: rec}
	token := GenerateClaimToken()
	if err := st.IssueTelegramClaim("a@b.c", token); err != nil {
		t.Fatal(err)
	}
	var ttl int
	var stored string
	if err := st.DB().QueryRow(`SELECT substr(tg_claim_token,67)-unixepoch(),tg_claim_token FROM clients WHERE email='a@b.c'`).Scan(&ttl, &stored); err != nil || ttl < 86390 || ttl > 86400 || strings.Contains(stored, token) {
		t.Fatal(ttl, err)
	}
	if _, err := st.DB().Exec(`UPDATE clients SET tg_claim_token=substr(tg_claim_token,1,66)||unixepoch()`); err != nil {
		t.Fatal(err)
	}
	b.handleClaim(t.Context(), 123, token)
	next := GenerateClaimToken()
	if err := st.IssueTelegramClaim("a@b.c", next); err != nil {
		t.Fatal(err)
	}
	b.handleClaim(t.Context(), 123, token)
	b.handleClaim(t.Context(), -50, next)
	if len(rec.calls) != 0 {
		t.Fatal("expired, replaced or group claim")
	}
	var wg sync.WaitGroup
	for i := int64(100); i < 108; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); b.handleClaim(t.Context(), i, next) }()
	}
	wg.Wait()
	if len(rec.calls) != 1 || !strings.Contains(rec.calls[0], "привязаны") {
		t.Fatal("expected one successful claim", len(rec.calls))
	}
}
func TestPrivacyUpgrade(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	st.UpsertClient(store.Client{Email: "a@b.c", UUID: "u", SubID: "s", Enabled: true})
	if _, err = st.DB().Exec(`UPDATE clients SET tg_chat_id=123,tg_claim_token='legacy'`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var count int
	if err = st.DB().QueryRow(`SELECT count(*) FROM clients WHERE tg_chat_id=123 AND tg_claim_token=''`).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	if _, err = st.DB().Exec(`UPDATE clients SET tg_chat_id=0`); err != nil {
		t.Fatal(err)
	}
	if err = st.IssueTelegramClaim("a@b.c", GenerateClaimToken()); err != nil {
		t.Fatal(err)
	}
	st.Close()
	st, err = store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.DB().QueryRow(`SELECT count(*) FROM clients WHERE tg_claim_token!='' AND CAST(substr(tg_claim_token,67) AS INTEGER)>unixepoch()`).Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
}
