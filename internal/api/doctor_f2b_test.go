package api

import (
	"context"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/auth"
)

func TestDoctorFail2banOwner(t *testing.T) {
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
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("LOG", dir+"/log")
	for _, name := range []string{"systemctl", "fail2ban-client"} {
		if err := os.WriteFile(dir+"/"+name, []byte(`#!/bin/sh
echo "$*" >> "$LOG"
if [ "$1" = is-active ]; then exit 3; fi`), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, mode := range []string{"anonymous", "key", "owner"} {
		req := httptest.NewRequest("POST", "/api/doctor/fix", strings.NewReader(`{"id":"f2b"}`))
		if mode != "anonymous" {
			req.AddCookie(login.Result().Cookies()[0])
		}
		if mode == "key" {
			req = req.WithContext(context.WithValue(req.Context(), apiKeyCtxKey{}, &apiKeyPrincipal{Scope: "full"}))
		}
		rec := httptest.NewRecorder()
		srv.doctorFix(rec, req)
		log, _ := os.ReadFile(dir + "/log")
		if mode == "owner" {
			if !strings.Contains(rec.Body.String(), `"ok":true`) || !strings.Contains(string(log), "enable --now fail2ban") || !strings.Contains(string(log), "status sshd") {
				t.Errorf("%s: %s %s", mode, rec.Body, log)
			}
		} else if rec.Code != 403 || len(log) != 0 {
			t.Errorf("%s: %d %s", mode, rec.Code, log)
		}
	}
}
