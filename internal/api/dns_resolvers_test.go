package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDNSConfiguredOnly(t *testing.T) {
	s, owner := newAPITestServer(t)
	old := masterConfigPath
	t.Cleanup(func() { masterConfigPath = old })
	masterConfigPath = filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(masterConfigPath, []byte(`{"dns":{"servers":["https://dns.google/private?token=PRIVATE", "127.0.0.1", {"address":"example.com","port":9000}]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		body string
		code int
	}{{`{"host":"example.org"}`, 400}, {`{"source":"https://example.org"}`, 400}, {`{"source":"xray"}`, 200}} {
		r := migrationRequest(tc.body)
		r.URL.Path = "/api/server/dns/resolvers"
		owner(r)
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Errorf("got %d want %d", w.Code, tc.code)
			continue
		}
		if tc.code != 200 {
			continue
		}
		var result struct {
			Checks  []struct{ Network, Type, Server, Status string }
			Omitted int
		}
		if json.Unmarshal(w.Body.Bytes(), &result) != nil || strings.Contains(w.Body.String(), "PRIVATE") || len(result.Checks) != 4 || result.Omitted != 2 {
			t.Fatal("wrong redaction or checks")
		}
		for _, c := range result.Checks {
			if c.Server != "127.0.0.1" || c.Status == "" {
				t.Fatal(c)
			}
		}
	}
}
