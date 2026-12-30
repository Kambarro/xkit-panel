package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDNSRoutesOwner(t *testing.T) {
	s, owner := newAPITestServer(t)
	if err := s.store.UpsertNode(store.Node{ID: "a", Name: "One", Host: "invalid.example", Enabled: true, Health: "down", TunnelCfg: "private"}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting("exit_dns_test", "private"); err != nil {
		t.Fatal(err)
	}
	if w := serveAdmin(t, s, "GET", "/api/settings?key=exit_dns_test", "", owner); w.Code != 404 || strings.Contains(w.Body.String(), "private") {
		t.Errorf("internal key status %d", w.Code)
	}
	for _, path := range []string{"/api/server/dns/node", "/api/server/dns/system", "/api/nodes/dns-path", "/api/server/dns/policy"} {
		for _, tc := range []struct {
			name string
			want int
		}{{"guest", 401}, {"foreign", 403}, {"key", 403}, {"bad", 400}} {
			r := migrationRequest(`{"host":"not-allowed"}`)
			r.URL.Path = path
			if tc.name != "guest" {
				owner(r)
			}
			if tc.name == "foreign" {
				r.Header.Set("Origin", "https://foreign.invalid")
			}
			if tc.name == "key" {
				r.Header.Set("Authorization", "Bearer not-accepted")
			}
			w := httptest.NewRecorder()
			s.Router().ServeHTTP(w, r)
			if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s %s: %d want %d no-store", path, tc.name, w.Code, tc.want)
			}
		}
	}
	for _, tc := range []struct{ path, body, want string }{
		{"/api/server/dns/node", `{"id":"a","scope":"awg"}`, "unavailable"},
		{"/api/nodes/dns-path", `{"id":"a","action":"status"}`, "disabled"},
		{"/api/server/dns/policy", `{"action":"status"}`, "ready"},
	} {
		r := migrationRequest(tc.body)
		r.URL.Path = tc.path
		owner(r)
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		var result struct{ State string }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.State != tc.want || strings.Contains(w.Body.String(), "private") {
			t.Errorf("%s got %d %q", tc.path, w.Code, result.State)
		}
	}
	if n := s.getNode("a"); n == nil || n.Health != "down" {
		t.Error("diagnostics changed health")
	}
}
