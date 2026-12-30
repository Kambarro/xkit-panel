package api

import (
	"net/http/httptest"
	"testing"
)

const dnsCheckPath = "/api/server/dns/check"

func TestServerDNSAccess(t *testing.T) {
	s, owner := newAPITestServer(t)
	h := s.APIKeyAuth(s.auth.Require("/login", s.Router()), s.Router())
	for _, tc := range []struct {
		name, body string
		want       int
	}{
		{"busy", `{}`, 409}, {"anonymous", `{}`, 401}, {"foreign", `{}`, 403}, {"mixed", `{}`, 403},
		{"destination", `{"address":"192.0.2.1"}`, 400}, {"null", `null`, 400}, {"parameter", `{}`, 400},
	} {
		r := migrationRequest(tc.body)
		r.URL.Path = dnsCheckPath
		if tc.name != "anonymous" {
			owner(r)
		}
		s.dnsBusy.Store(tc.name == "busy")
		switch tc.name {
		case "foreign":
			r.Header.Set("Origin", "https://other.invalid")
		case "mixed":
			r.Header.Set("Authorization", "Bearer "+createKeyNamed(t, s, owner, "dns-check", "full"))
		case "parameter":
			r.URL.RawQuery = "server=192.0.2.2"
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: %d want %d", tc.name, w.Code, tc.want)
		}
	}
}
