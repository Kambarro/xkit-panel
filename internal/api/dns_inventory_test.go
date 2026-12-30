package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDNSInventoryPrivate(t *testing.T) {
	s, owner := newAPITestServer(t)
	for _, n := range []store.Node{{ID: "a", Name: "One", Host: "private.invalid", Enabled: true, TunnelCfg: "PRIVATE", Health: "down"}, {ID: "b", Name: "Two", Enabled: false}} {
		if err := s.store.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}
	h := s.Router()
	for _, tc := range []struct {
		name, body string
		code       int
	}{
		{"guest", "{}", 401}, {"foreign", "{}", 403}, {"key", "{}", 403}, {"url", "{}", 400}, {"override", `{"host":"not-allowed"}`, 400}, {"ok", "{}", 200}, {"revoked", "{}", 403},
	} {
		r := migrationRequest(tc.body)
		r.URL.Path = "/api/server/dns/targets"
		if tc.name != "guest" {
			owner(r)
		}
		switch tc.name {
		case "foreign":
			r.Header.Set("Origin", "https://other.invalid")
		case "key":
			r.Header.Set("Authorization", "Bearer not-accepted")
		case "url":
			r.URL.RawQuery = "id=wrong"
		case "revoked":
			if _, err := s.store.DB().Exec(`DELETE FROM sessions`); err != nil {
				t.Fatal(err)
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Errorf("%s: %d want %d", tc.name, w.Code, tc.code)
			continue
		}
		if w.Code == 200 {
			var data struct {
				Nodes []struct {
					ID, Name string
					Enabled  bool
				}
			}
			if w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &data) != nil || len(data.Nodes) != 2 || strings.Contains(strings.ToLower(w.Body.String()), "private") {
				t.Fatal("bad inventory")
			}
			for _, n := range data.Nodes {
				if n.Enabled != (n.ID == "a") || n.Name == "" {
					t.Fatal(n)
				}
			}
		}
	}
}
