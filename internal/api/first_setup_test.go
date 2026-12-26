package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/auth"
	"github.com/kambarro/xkit-panel/internal/store"
)

func setupRequest(t *testing.T, s *Server, cookie *http.Cookie, action, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest("POST", "/api/wizard/"+action, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	if action == "done" {
		s.wizardDone(rec, r)
	} else {
		s.wizardProtocols(rec, r)
	}
	return rec
}

func setupLogin(t *testing.T, s *Server) *http.Cookie {
	t.Helper()
	a := auth.New(s.store)
	s.SetAuth(a)
	if _, err := a.EnsureAdmin("owner", "fixture"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.store.DB().Exec(`UPDATE admins SET must_change=0 WHERE username='owner'`); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting("pass_changed", "1"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	if !a.Login(rec, httptest.NewRequest("POST", "/", nil), "owner", "fixture") {
		t.Fatal("login")
	}
	return rec.Result().Cookies()[0]
}

func readSetup(t *testing.T, s *Server) map[string]any {
	t.Helper()
	r := httptest.NewRecorder()
	s.setupStatus(r, httptest.NewRequest("GET", "/api/setup-status", nil))
	var data map[string]any
	if err := json.Unmarshal(r.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	return data
}

func TestFirstSetupFailedPresetNeverAdvances(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "test", "test.invalid")
	if rec := setupRequest(t, s, nil, "protocols", `{"selected":["amnezia"]}`); rec.Code < 400 {
		t.Fatal("expected preset failure")
	}
	if v := st.GetSetting("setup_protocols", ""); v != "" {
		t.Fatal("failed selection committed")
	}
}

func TestFirstSetupInterruptedAndSkip(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "test", "test.invalid")
	cookie := setupLogin(t, s)
	const draft = `{"setup":"draft","selected":["reality","xhttp"]}`
	if r := setupRequest(t, s, nil, "protocols", draft); r.Code != 401 {
		t.Fatalf("no session: %d", r.Code)
	}
	if r := setupRequest(t, s, cookie, "protocols", draft); r.Code != 200 {
		t.Fatalf("draft: %d", r.Code)
	}
	// A partial apply can already have added non-anchor inbounds.
	for _, tag := range []string{"vless-reality", "preset-xhttp"} {
		if err := st.UpsertInbound(store.Inbound{Tag: tag, Protocol: "vless", Port: 4100 + len(tag), Enabled: true, InSub: true}); err != nil {
			t.Fatal(err)
		}
	}
	state := readSetup(t, NewServer(st, nil, "test", "test.invalid"))
	if state["wizard_step"] != float64(1) || state["complete"] != false || state["protocols_selected"] != false {
		t.Fatal("draft lost or falsely completed")
	}
	if r := setupRequest(t, s, cookie, "done", `{"revision":1}`); r.Code != 409 || st.GetSetting("wizard_done", "") != "" {
		t.Fatal("completed without Xray")
	}
	if r := setupRequest(t, s, cookie, "done", `{"skip":true,"revision":1}`); r.Code != 200 {
		t.Fatalf("skip: %d", r.Code)
	}
	state = readSetup(t, s)
	if state["complete"] != false || state["wizard_skipped"] != true {
		t.Fatal("skip != success")
	}
}

func TestFirstSetupCannotAdoptExistingInstallation(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "test", "test.invalid")
	cookie := setupLogin(t, s)
	if err := st.UpsertClient(store.Client{Email: "admin@xkit.local", UUID: "existing", SubID: "other", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if r := setupRequest(t, s, cookie, "protocols", `{"setup":"prepare","selected":["reality"]}`); r.Code != 409 {
		t.Fatalf("existing account: %d", r.Code)
	}
	cl, _ := st.GetClient("admin@xkit.local")
	if cl == nil || cl.Enabled || cl.UUID != "existing" || st.GetSetting("wizard_progress", "") != "" {
		t.Fatal("old setup changed")
	}
	if readSetup(t, s)["established"] != true {
		t.Fatal("disabled account still belongs to an existing installation")
	}
}

func TestFirstSetupNoHiddenRealityFallback(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "test", "test.invalid")
	if err := st.UpsertInbound(store.Inbound{Tag: "vless-reality", Protocol: "vless", Network: "tcp", Security: "reality", Port: 443, Enabled: true, InSub: false}); err != nil {
		t.Fatal(err)
	}
	if len(s.SubscriptionLinks("test", "test@xkit.local", "Test", "sub")) != 0 {
		t.Fatal("legacy fallback leaked a hidden profile")
	}
}
func TestFirstSetupClaimAndRevision(t *testing.T) {
	t.Setenv("XKIT_DB", t.TempDir()+"/panel.db")
	st := testStoreAPI(t)
	s := NewServer(st, nil, "test", "test.invalid")
	cookie := setupLogin(t, s)
	const draft = `{"setup":"draft","selected":["reality"]}`
	if r := setupRequest(t, s, cookie, "protocols", draft); r.Code != 200 {
		t.Fatal(r.Code)
	}
	if r := setupRequest(t, s, cookie, "protocols", draft); r.Code != 409 {
		t.Fatal("stale tab accepted")
	}
	if err := st.UpsertClient(store.Client{Email: "other@xkit.local", UUID: "existing", SubID: "other", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if r := setupRequest(t, s, cookie, "protocols", `{"setup":"prepare","revision":1,"selected":["reality"]}`); r.Code != 409 {
		t.Fatalf("an old draft can change a now-used panel: %d", r.Code)
	}
}

func TestFirstSetupLostResponseDoesNotRotateCredentials(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "test", "test.invalid")
	state := setupProgress{Step: 1, Revision: 1, Selected: []string{"reality"}}
	if err := s.provisionFirst(t.Context(), &state); err != nil {
		t.Fatal(err)
	}
	a, err := st.GetClient(firstEmail)
	if err != nil || a == nil {
		t.Fatal("missing owner")
	}
	afterRestart := NewServer(st, nil, "test", "test.invalid")
	saved, err := afterRestart.setupProgress()
	if err != nil {
		t.Fatal(err)
	}
	if err := afterRestart.provisionFirst(t.Context(), &saved); err != nil {
		t.Fatal(err)
	}
	b, err := st.GetClient(firstEmail)
	if err != nil || b == nil || a.UUID != b.UUID || a.SubID != b.SubID || b.Expiry != 0 || b.QuotaBytes != 0 || st.ClientHWIDLimit(b.Email) != 0 {
		t.Fatal("owner changed or limited")
	}
	b.SubID = "replaced"
	if err := st.UpsertClient(*b); err != nil {
		t.Fatal(err)
	}
	if err := afterRestart.provisionFirst(t.Context(), &saved); err == nil {
		t.Fatal("adopted a replacement record")
	}
}
