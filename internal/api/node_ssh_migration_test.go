package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

const migrationBody = `{"id":"ssh-test","confirm":true}`

func migrationRequest(body string) *http.Request {
	r := httptest.NewRequest("POST", "https://panel.example/api/nodes/migrate-ssh", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	r.Header.Set("Origin", "https://panel.example")
	return r
}

func TestNodeMigrateSSHAdminOnly(t *testing.T) {
	s, admin := newAPITestServer(t)
	key := createKeyNamed(t, s, admin, "migration", "full")
	inner := s.guardNodePath(s.nodeMigrateSSH)
	middleware := s.APIKeyAuth(s.auth.Require("/login", inner), inner)
	for _, tc := range []struct {
		name string
		want int
		edit func(*http.Request)
	}{
		{"no session", 401, func(r *http.Request) { r.Header.Del("Cookie") }},
		{"fake cookie", 401, func(r *http.Request) { r.Header.Set("Cookie", "xkit_session=invalid") }},
		{"authorization", 403, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+key) }},
		{"principal", 403, func(r *http.Request) {
			*r = *r.WithContext(context.WithValue(r.Context(), apiKeyCtxKey{}, &apiKeyPrincipal{Scope: "full"}))
		}},
		{"method", 405, func(r *http.Request) { r.Method = "GET" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := migrationRequest(migrationBody)
			admin(r)
			tc.edit(r)
			w := httptest.NewRecorder()
			inner(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d, want %d", w.Code, tc.want)
			}
		})
	}
	for _, cookie := range []bool{false, true} {
		r := migrationRequest(migrationBody)
		if cookie {
			admin(r)
		}
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		middleware.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Errorf("full API key, cookie=%v: status %d", cookie, w.Code)
		}
	}
	for _, change := range []string{`UPDATE admins SET must_change=1`, `UPDATE admins SET username='other', must_change=0`} {
		if _, err := s.store.DB().Exec(change); err != nil {
			t.Fatal(err)
		}
		r := migrationRequest(migrationBody)
		admin(r)
		w := httptest.NewRecorder()
		inner(w, r)
		if w.Code != 403 {
			t.Errorf("after %s: status %d", change, w.Code)
		}
	}
}

func TestNodeMigrateSSHRequest(t *testing.T) {
	s, admin := newAPITestServer(t)
	check := func(r *http.Request, want int) {
		t.Helper()
		admin(r)
		w := httptest.NewRecorder()
		s.nodeMigrateSSH(w, r)
		if w.Code != want {
			t.Errorf("status %d, want %d: %s", w.Code, want, w.Body)
		}
	}
	for _, media := range []string{"", "text/plain", "multipart/form-data", "application/x-www-form-urlencoded", "application/jsonx", "application/json; invalid"} {
		r := migrationRequest(migrationBody)
		r.Header.Set("Content-Type", media)
		check(r, 415)
	}
	r := migrationRequest(migrationBody)
	r.Header.Add("Content-Type", "text/plain")
	check(r, 415)
	for _, origin := range []string{"null", "https://panel.example.evil", "https://panel.example:8443", "http://panel.example", "https://panel.example@evil.example"} {
		r := migrationRequest(migrationBody)
		r.Header.Set("Origin", origin)
		check(r, 403)
	}
	r = migrationRequest(migrationBody)
	r.Header.Add("Origin", "https://foreign.example")
	check(r, 403)
	for _, body := range []string{
		`{`, `{"confirm":true}`, `{"id":" ","confirm":true}`, `{"id":"ssh-test"}`,
		`{"id":"ssh-test","confirm":false}`, `{"id":"ssh-test","confirm":"true"}`,
		`{"id":"ssh-test","confirm":false,"confirm":true}`, `{"id":"ssh-test","confirm":true,"port":1234}`,
		migrationBody + `{}`, migrationBody + strings.Repeat(" ", 4096),
	} {
		check(migrationRequest(body), 400)
	}
}

func TestNodeMigrateSSHProxyOrigin(t *testing.T) {
	s, admin := newAPITestServer(t)
	for _, tc := range []struct {
		host, origin string
		want         int
	}{
		{"panel.example", "https://PANEL.example:8443", 404}, // nginx $host strips :8443; unknown node
		{"panel.example:8443", "https://panel.example:8443", 404},
		{"panel.example:443", "https://panel.example:8443", 403},
		{"panel.example", "https://panel.example.evil:8443", 403},
		{"panel.example", "https://panel.example:8444", 403},
		{"panel.example", "http://panel.example:8443", 403},
		{"panel.example", "https://panel.example:8443/", 403},
	} {
		r := migrationRequest(migrationBody)
		r.TLS, r.Host = nil, tc.host
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("Origin", tc.origin)
		admin(r)
		w := httptest.NewRecorder()
		s.nodeMigrateSSH(w, r)
		if w.Code != tc.want {
			t.Errorf("host=%s origin=%s: status %d, want %d", tc.host, tc.origin, w.Code, tc.want)
		}
	}
}

func TestNodeMigrateSSHPreflight(t *testing.T) {
	s, admin := newAPITestServer(t)
	for _, n := range []store.Node{
		{ID: "disabled", SSHPort: 22},
		{ID: "moved", Enabled: true, SSHPort: 22222, Port: 22},
		{ID: "installing", Enabled: true, SSHPort: 22, Health: "provisioning"},
	} {
		if err := s.store.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
		r := migrationRequest(`{"id":"` + n.ID + `","confirm":true}`)
		admin(r)
		w := httptest.NewRecorder()
		s.guardNodePath(s.nodeMigrateSSH)(w, r)
		if w.Code != 409 {
			t.Errorf("%s: status %d, want 409", n.ID, w.Code)
		}
	}
	for _, proxy := range []bool{false, true} {
		r := migrationRequest(migrationBody)
		if proxy {
			r.TLS = nil
			r.Header.Set("X-Forwarded-Proto", "https")
		} else {
			r.Header.Del("Origin")
		}
		admin(r)
		w := httptest.NewRecorder()
		s.nodeMigrateSSH(w, r)
		if w.Code != 404 {
			t.Errorf("unknown node, proxy=%v: status %d", proxy, w.Code)
		}
	}
}

func TestNodeMigrateSSHApplyJob(t *testing.T) {
	s, admin := newAPITestServer(t)
	const id = "ssh-test"
	// Дублированный адрес останавливает MigrateLegacySSH до DNS и SSH.
	for _, nodeID := range []string{id, "other"} {
		if err := s.store.UpsertNode(store.Node{ID: nodeID, Host: "127.0.0.1", SSHPort: 22, Enabled: true, Health: "alive"}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		applyJobsMu.Lock()
		delete(applyJobs, id)
		applyJobsMu.Unlock()
	})
	post := func(h http.HandlerFunc) *httptest.ResponseRecorder {
		r := migrationRequest(migrationBody)
		admin(r)
		w := httptest.NewRecorder()
		h(w, r)
		return w
	}
	release := make(chan struct{})
	if _, ok := s.startApplyJob(id, "transport", func() error { <-release; return nil }); !ok {
		t.Fatal("could not reserve job")
	}
	busy := post(s.nodeMigrateSSH)
	close(release)
	pollApplyDone(t, id)
	if busy.Code != 409 {
		t.Errorf("concurrent apply: status %d", busy.Code)
	}

	w := post(s.guardNodePath(s.nodeMigrateSSH))
	failed, msg := pollApplyDone(t, id)
	var result struct {
		ID     string `json:"id"`
		Job    string `json:"job_id"`
		Status string `json:"status"`
		OK     bool   `json:"ok"`
	}
	if w.Code != 202 || w.Result().Header.Get("Content-Type") != "application/json" || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.ID != id || result.Job == "" || result.Job == id || result.Status != "pending" || result.OK {
		t.Fatalf("expected pending job, got %d: %s", w.Code, w.Body)
	}
	if !failed || !strings.Contains(msg, "неоднозначный адрес") {
		t.Errorf("migration error not propagated: %q", msg)
	}
	if n := s.getNode(id); n == nil || n.SSHPort != 22 {
		t.Error("SSH port changed on failure")
	}
}
