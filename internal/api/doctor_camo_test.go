package api

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/auth"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDoctorNodeCamoAdminOnly(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "test.local")
	au := auth.New(st)
	srv.SetAuth(au)
	if _, err := au.EnsureAdmin("owner", "fixture"); err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	if !au.Login(login, httptest.NewRequest("POST", "/", nil), "owner", "fixture") {
		t.Fatal("login")
	}
	// Занятый туннелем порт даёт warn до любых сетевых операций.
	if err := st.UpsertNode(store.Node{ID: "busy", Host: "site.example.org", Port: 443, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	router := srv.Router()
	for _, mode := range []string{"anonymous", "key", "no-confirm", "form", "owner"} {
		body := `{"confirm":true}`
		if mode == "no-confirm" {
			body = `{}`
		}
		req := httptest.NewRequest("POST", "/api/camo/sync-nodes", strings.NewReader(body))
		if mode != "form" {
			req.Header.Set("Content-Type", "application/json")
		}
		if mode != "anonymous" {
			req.AddCookie(login.Result().Cookies()[0])
		}
		if mode == "key" {
			req = req.WithContext(context.WithValue(req.Context(), apiKeyCtxKey{}, &apiKeyPrincipal{Scope: "full"}))
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if (rec.Code == 200) != (mode == "owner") {
			t.Errorf("sync %s: %d", mode, rec.Code)
		}
	}
	for _, mode := range []string{"anonymous", "key", "header", "owner"} {
		req := httptest.NewRequest("POST", "/api/doctor/fix", strings.NewReader(`{"id":"node-camo:busy","confirm":true}`))
		if mode != "anonymous" {
			req.AddCookie(login.Result().Cookies()[0])
		}
		switch mode {
		case "key":
			req = req.WithContext(context.WithValue(req.Context(), apiKeyCtxKey{}, &apiKeyPrincipal{Scope: "full"}))
		case "header":
			req.Header.Set("Authorization", "Bearer fixture")
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		want := 403
		if mode == "owner" {
			want = 409
			if !strings.Contains(rec.Body.String(), "443") {
				t.Errorf("ожидалось предупреждение о порте: %s", rec.Body)
			}
		}
		if rec.Code != want || !strings.Contains(rec.Body.String(), `"ok":false`) {
			t.Errorf("%s: %d %s", mode, rec.Code, rec.Body)
		}
	}
}
