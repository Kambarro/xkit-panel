package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExcludeAppsRoutesRespectPrefixAndScopes(t *testing.T) {
	s, admin := newAPITestServer(t)
	read := createKeyNamed(t, s, admin, "read-apps", "read")
	full := createKeyNamed(t, s, admin, "manage-apps", "full")
	const prefix = "/hidden"
	s.SetAPIPrefix(prefix)
	inner := http.StripPrefix(prefix, s.Router())
	mux := http.NewServeMux()
	mux.Handle(prefix+"/api/", s.APIKeyAuth(s.auth.Require(prefix+"/login", inner), inner))
	for _, tc := range []struct {
		name, method, path, key string
		cookie                  bool
		want                    int
	}{
		{"anonymous", "GET", "/api/routing/exclude-apps", "", false, http.StatusUnauthorized},
		{"admin-read", "GET", "/api/routing/exclude-apps", "", true, http.StatusOK},
		{"read-key", "GET", "/api/routing/exclude-apps", read, false, http.StatusOK},
		{"read-denied", "POST", "/api/routing/exclude-apps", read, false, http.StatusForbidden},
		{"full-save", "POST", "/api/routing/exclude-apps", full, false, http.StatusOK},
		{"full-reset", "POST", "/api/routing/exclude-apps/reset", full, false, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, prefix+tc.path, strings.NewReader(`{"enabled":true,"extra_packages":["com.example.Custom"]}`))
			r.Header.Set("Content-Type", "application/json")
			if tc.key != "" {
				r.Header.Set("Authorization", "Bearer "+tc.key)
			}
			if tc.cookie {
				admin(r)
			}
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("code=%d want=%d body=%s", w.Code, tc.want, w.Body.String())
			}
		})
	}
}
