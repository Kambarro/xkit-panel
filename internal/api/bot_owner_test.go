package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTelegramOwnerAndSettings(t *testing.T) {
	srv, owner := newAPITestServer(t)
	call := func(admin, kind string) int {
		b, _ := json.Marshal(map[string]string{"token": "123456:" + strings.Repeat("x", 25), "admin": admin})
		req := httptest.NewRequest("POST", "/api/bot", strings.NewReader(string(b)))
		owner(req)
		req.Header.Set("Content-Type", "application/json")
		if kind == "bearer" {
			req.Header.Set("Authorization", "Bearer example")
		}
		if kind == "origin" {
			req.Header.Set("Origin", "https://other.invalid")
		}
		rec := httptest.NewRecorder()
		srv.botConfigure(rec, req)
		return rec.Code
	}
	for _, kind := range []string{"bearer", "origin"} {
		if got := call("55", kind); got != 403 {
			t.Errorf("%s: %d", kind, got)
		}
	}
	if got := call("-999", ""); got != 400 {
		t.Errorf("group: %d", got)
	}
	if got := call("55", ""); got != 200 {
		t.Fatalf("owner: %d", got)
	}
	rec := httptest.NewRecorder()
	srv.getSettings(rec, httptest.NewRequest("GET", "/api/settings?key=tg_token", nil))
	if rec.Code != 404 {
		t.Error("bot credential in general settings")
	}
	if _, err := srv.store.DB().Exec(`PRAGMA query_only=ON`); err != nil {
		t.Fatal(err)
	}
	if got := call("66", ""); got != 500 || srv.store.GetSetting("tg_admin", "") != "55" {
		t.Errorf("failed configuration reported as %d", got)
	}
}
