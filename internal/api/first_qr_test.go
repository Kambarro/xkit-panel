package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
	qrcode "github.com/skip2/go-qrcode"
)

func TestFirstSetupPrivateSubscriptionQR(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertClient(store.Client{Email: firstEmail, UUID: newUUID(), SubID: randHex(8), Enabled: true}); err != nil {
		t.Fatal(err)
	}
	s := NewServer(st, nil, "test", "test.invalid")
	rec := httptest.NewRecorder()
	s.clientSubscription(rec, httptest.NewRequest("GET", "/api/subscription?email=admin%40xkit.local&qr=1", nil))
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("cacheable subscription")
	}
	var d struct {
		URL string `json:"subscription_url"`
		QR  string `json:"subscription_qr"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	expected, err := qrcode.Encode(d.URL, qrcode.Medium, 256)
	if err != nil || d.URL == "" || d.QR != "data:image/png;base64,"+base64.StdEncoding.EncodeToString(expected) {
		t.Fatal("QR does not match the subscription")
	}
	rec = httptest.NewRecorder()
	s.qrCode(rec, httptest.NewRequest("GET", "/api/qr?data=fixture", nil))
	if rec.Code != 200 || !strings.Contains(rec.Header().Get("Cache-Control"), "no-store") {
		t.Fatal("legacy profile QR must not be cached either")
	}
}

func TestFirstSetupWizardSubscription(t *testing.T) {
	t.Setenv("XKIT_XRAY_BIN", "") // use the in-process fixture only
	s, cl := firstSetupFixture(t, "reality")
	cookie := setupLogin(t, s)
	router := s.Router()
	state := setupProgress{Step: 3, Revision: 7, Selected: []string{"reality"}, Owner: clientStamp(&cl)}
	if err := s.saveProgress(state); err != nil {
		t.Fatal(err)
	}
	const path = "/api/wizard/subscription?revision=7"
	get := func(path string) *http.Request {
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(cookie)
		return r
	}
	check := func(r *http.Request, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want || w.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("got %d (%q), want %d private, no-store", w.Code, w.Header().Get("Cache-Control"), want)
		}
		if want != 200 {
			for _, secret := range []string{cl.UUID, cl.SubID, "subscription_url", "subscription_qr", "data:image/"} {
				if strings.Contains(w.Body.String(), secret) {
					t.Fatal("denied response leaked credentials")
				}
			}
		}
		return w
	}
	check(get(path), 409) // saved client, no live account
	if err := s.xray.AddUser(t.Context(), realityAnchorTag, cl.Email, cl.UUID, ""); err != nil {
		t.Fatal(err)
	}
	check(httptest.NewRequest("GET", path, nil), 403)
	bearer := get(path)
	bearer.Header.Set("Authorization", "Bearer fixture")
	check(bearer, 403)
	check(get(path).WithContext(context.WithValue(t.Context(), apiKeyCtxKey{}, true)), 403)
	check(get("/api/wizard/subscription"), 400)
	check(get(path+"&email=other"), 400)
	check(get(path+"&revision=6"), 400)
	check(get("/api/wizard/subscription?revision=6"), 409)
	s.wizardMu.Lock()
	check(get(path), 409)
	s.wizardMu.Unlock()
	w := check(get(path), 200)
	var got struct {
		firstChecks
		URL   string   `json:"subscription_url"`
		QR    string   `json:"subscription_qr"`
		Links []string `json:"links"`
	}
	url := "https://test.invalid/" + s.store.SubPrefix() + "/" + cl.SubID
	qr, err := httpx.QRDataURL(url)
	if err != nil || json.Unmarshal(w.Body.Bytes(), &got) != nil || !got.OK || got.Step != 3 || got.Revision != state.Revision ||
		got.URL != url || got.QR != qr || len(got.Links) != 1 || !strings.Contains(got.Links[0], cl.UUID) {
		t.Fatal("expected the checked personal subscription and its QR")
	}
	cl.SubID = randHex(8) // same email and live UUID, different owner fingerprint
	if err := s.store.UpsertClient(cl); err != nil {
		t.Fatal(err)
	}
	check(get(path), 409)
	state.Step, state.Owner = 2, clientStamp(&cl)
	if err := s.saveProgress(state); err != nil {
		t.Fatal(err)
	}
	check(get(path), 409)
}
