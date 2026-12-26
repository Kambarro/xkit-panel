package clientsapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
)

// TestPublicClientAdsBlock — публичный селектор ads-block по subId:
// GET/POST, *int (missing/null → 400), Content-Type guard, no-op same level,
// per-client cooldown (ads_changed_at, не country), payload email игнорируется,
// disabled/unknown subId → 404. Запись — тот же Store-механизм, что у админки.
func TestPublicClientAdsBlock(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertClient(store.Client{
		Email: "pub@xkit.local", UUID: "11111111-1111-4111-8111-111111111111",
		SubID: "subpub", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	// отдельный клиент — payload email не должен затронуть его (subID = единственный идентификатор).
	if err := st.UpsertClient(store.Client{
		Email: "attacker@x", UUID: "22222222-2222-4222-8222-222222222222",
		SubID: "subatk", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	a := NewDeps(Deps{Store: st})

	// GET → level 0.
	w := httptest.NewRecorder()
	a.PublicClientAdsBlock(w, httptest.NewRequest(http.MethodGet, "/x/subpub/ads-block", nil), "subpub")
	if w.Code != 200 {
		t.Fatalf("GET: %d %s", w.Code, w.Body.String())
	}
	var get struct {
		Level int `json:"level"`
	}
	json.Unmarshal(w.Body.Bytes(), &get)
	if get.Level != 0 {
		t.Fatalf("GET level=%d want 0", get.Level)
	}

	// POST valid 0→2 with application/json; payload email ignored (subID trusted).
	post := func(body, ct string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/x/subpub/ads-block", strings.NewReader(body))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		w := httptest.NewRecorder()
		a.PublicClientAdsBlock(w, req, "subpub")
		return w
	}
	w = post(`{"level":2,"email":"attacker@x"}`, "application/json")
	var receipt map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &receipt) != nil || receipt["applied"] != false || receipt["email"] != nil || receipt["ok"] != true {
		t.Errorf("POST 0→2: %d %s", w.Code, w.Body.String())
	}
	if got := st.AdsBlock("pub@xkit.local"); got != 2 {
		t.Fatalf("stored level=%d want 2 (payload email must be ignored)", got)
	}
	// attacker@x не затронут (subID — единственный идентификатор доверия).
	if got := st.AdsBlock("attacker@x"); got != 0 {
		t.Fatalf("payload email attacker@x changed to %d — must stay 0", got)
	}

	// no-op same level → 200 ok, без события, без изменения ads_changed_at.
	var changedBefore int64
	st.DB().QueryRow(`SELECT ads_changed_at FROM clients WHERE email='pub@xkit.local'`).Scan(&changedBefore)
	w = post(`{"level":2}`, "application/json")
	receipt = nil
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &receipt) != nil || receipt["applied"] != false || receipt["ok"] != true {
		t.Errorf("no-op same level: %d %s", w.Code, w.Body)
	}
	var changedAfter int64
	st.DB().QueryRow(`SELECT ads_changed_at FROM clients WHERE email='pub@xkit.local'`).Scan(&changedAfter)
	if changedBefore != changedAfter {
		t.Fatalf("no-op must not touch ads_changed_at: %d → %d", changedBefore, changedAfter)
	}

	// missing level → 400 (*int, не трактуем как 0).
	if w := post(`{}`, "application/json"); w.Code != 400 {
		t.Fatalf("missing level: %d want 400", w.Code)
	}
	// null level → 400.
	if w := post(`{"level":null}`, "application/json"); w.Code != 400 {
		t.Fatalf("null level: %d want 400", w.Code)
	}
	// out-of-range → 400.
	if w := post(`{"level":3}`, "application/json"); w.Code != 400 {
		t.Fatalf("level=3: %d want 400", w.Code)
	}

	// non-JSON Content-Type → 415 (anti cross-origin simple POST).
	if w := post(`level=1`, "application/x-www-form-urlencoded"); w.Code != 415 {
		t.Fatalf("form Content-Type: %d want 415", w.Code)
	}
	if w := post(`{"level":1}`, "text/plain"); w.Code != 415 {
		t.Fatalf("text/plain Content-Type: %d want 415", w.Code)
	}
	if w := post(`{"level":1}`, ""); w.Code != 415 {
		t.Fatalf("missing Content-Type: %d want 415", w.Code)
	}

	// cooldown: immediate 2→1 после смены 0→2 → 429.
	if w := post(`{"level":1}`, "application/json"); w.Code != 429 {
		t.Fatalf("cooldown immediate change: %d want 429", w.Code)
	}
	if got := st.AdsBlock("pub@xkit.local"); got != 2 {
		t.Fatalf("cooldown-blocked POST changed level to %d", got)
	}
	// после истечения cooldown → 200.
	st.DB().Exec(`UPDATE clients SET ads_changed_at=? WHERE email='pub@xkit.local'`, time.Now().Unix()-11)
	if w := post(`{"level":1}`, "application/json"); w.Code != 200 {
		t.Fatalf("post-cooldown change: %d want 200", w.Code)
	}
	if got := st.AdsBlock("pub@xkit.local"); got != 1 {
		t.Fatalf("post-cooldown level=%d want 1", got)
	}

	// disabled/unknown subId → 404.
	w = httptest.NewRecorder()
	a.PublicClientAdsBlock(w, httptest.NewRequest(http.MethodGet, "/x/deadbeef/ads-block", nil), "deadbeefdeadbeef")
	if w.Code != 404 {
		t.Fatalf("unknown subId GET: %d want 404", w.Code)
	}
	st.DB().Exec(`UPDATE clients SET enabled=0 WHERE email='pub@xkit.local'`)
	req := httptest.NewRequest(http.MethodPost, "/x/subpub/ads-block", strings.NewReader(`{"level":2}`))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	a.PublicClientAdsBlock(w, req, "subpub")
	if w.Code != 404 {
		t.Fatalf("disabled subId POST: %d want 404", w.Code)
	}
}

func TestAdsBlockReceipt(t *testing.T) {
	a := cardAPI(t)
	const email = "ads@example.com"
	if err := a.Store.UpsertClient(store.Client{Email: email, Enabled: true, SubID: "fixture"}); err != nil {
		t.Fatal(err)
	}
	for _, withController := range []bool{false, true} {
		req := httptest.NewRequest("POST", "/api/clients/ads-block", strings.NewReader(`{"email":"ads@example.com","level":2}`))
		if withController {
			a.ctrl = func() *balancer.Controller { return balancer.NewController(a.Store, nil) }
			req.Header.Set("X-XKIT-Receipt", "routing")
		}
		w := httptest.NewRecorder()
		a.SetClientAdsBlock(w, req)
		var got map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got["ok"] != true || got["email"] != email || got["level"] != float64(2) || got["applied"] != false || a.Store.AdsBlock(email) != 2 {
			t.Errorf("controller=%v: %d %s", withController, w.Code, w.Body)
		}
	}
}
