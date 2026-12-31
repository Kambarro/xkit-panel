package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSystemDNSAccess(t *testing.T) {
	s, owner := newAPITestServer(t)
	h := s.auth.Require("/login", http.HandlerFunc(s.systemDNS))
	s.dnsBusy.Store(true)
	for _, tt := range []struct {
		name, body string
		want       int
	}{
		{"anonymous", `{"action":"status"}`, 401}, {"foreign", `{"action":"status"}`, 403}, {"bearer", `{"action":"status"}`, 403},
		{"busy", `{"action":"status"}`, 409}, {"query", `{"action":"status"}`, 400},
		{"destination", `{"action":"check","servers":["1.1.1.1"]}`, 400}, {"empty", `{"action":"check","token":""}`, 400},
		{"null", `{"action":"check","confirm":null}`, 400}, {"duplicate", `{"action":"check","action":"preview"}`, 400},
		{"wrongCase", `{"Action":"check"}`, 400}, {"trailing", `{"action":"check"}{}`, 400},
		{"unknown", `{"action":"preview","port":53}`, 400}, {"emptyList", `{"action":"preview","servers":[]}`, 400},
		{"duplicateIP", `{"action":"preview","servers":["1.1.1.1","1.1.1.1"]}`, 400},
		{"noReserve", `{"action":"preview","servers":["1.1.1.1"]}`, 400},
		{"loopback", `{"action":"preview","servers":["127.0.0.1","1.1.1.1"]}`, 400},
		{"url", `{"action":"preview","servers":["https://example.com","1.1.1.1"]}`, 400},
		{"mixed", `{"action":"preview","servers":["1.1.1.1","8.8.8.8"],"restore":"previous"}`, 400},
		{"token", `{"action":"confirm","confirm":true}`, 400}, {"missingVote", `{"action":"rollback","token":"` + strings.Repeat("a", 64) + `"}`, 400},
		{"preview", `{"action":"preview","restore":"original"}`, 409},
		{"apply", `{"action":"apply","servers":["1.1.1.1","8.8.8.8"],"confirm":true,"token":"` + strings.Repeat("a", 74) + `"}`, 409},
		{"vote", `{"action":"confirm","confirm":true,"token":"` + strings.Repeat("a", 64) + `"}`, 409},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := migrationRequest(tt.body)
			r.URL.Path = "/api/server/dns/system"
			if tt.name != "anonymous" {
				owner(r)
			}
			switch tt.name {
			case "query":
				r.URL.RawQuery = "token=test"
			case "foreign":
				r.Header.Set("Origin", "https://other.invalid")
			case "bearer":
				r.Header.Set("Authorization", "Bearer invalid")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tt.want {
				t.Fatalf("want %d got %d: %s", tt.want, w.Code, w.Body.String())
			}
			if tt.want == 409 && !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Fatal("cacheable")
			}
		})
	}
}

func TestSystemDNSConfirmBusyBeforeExecution(t *testing.T) {
	s, owner := newAPITestServer(t)
	h := s.auth.Require("/login", http.HandlerFunc(s.systemDNS))
	t.Setenv("XKIT_DB", t.TempDir()+"/panel.db")
	for _, tc := range []struct{ name, reason, marker string }{
		{"dns", "busy", "not-started"},
		{"path", "busy", "not-started"},
		{"custom_db", "custom_db", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.dnsBusy.Store(tc.name == "dns")
			if tc.name == "path" {
				s.pathGuard.Lock()
				defer s.pathGuard.Unlock()
			}
			r := migrationRequest(`{"action":"confirm","confirm":true,"token":"` + strings.Repeat("a", 64) + `"}`)
			r.URL.Path = "/api/server/dns/system"
			owner(r)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 409 || !strings.Contains(w.Body.String(), `"reason":"`+tc.reason+`"`) || w.Header().Get("X-XKIT-DNS-Confirm") != tc.marker {
				t.Fatalf("confirm refusal: %d marker=%q %s", w.Code, w.Header().Get("X-XKIT-DNS-Confirm"), w.Body.String())
			}
		})
	}
}

func TestSystemDNSAdmission(t *testing.T) {
	s := &Server{}
	s.pathGuard.Lock()
	if s.reserveSystemDNS() {
		t.Fatal("overlapping node change")
	}
	s.pathGuard.Unlock()
	s.panelUpdate.Status = "ready"
	if s.reserveSystemDNS() {
		t.Fatal("update ready")
	}
	s.panelUpdate.Status = ""
	release := s.reserveSurvey("dns-fixture")
	if release == nil {
		t.Fatal("survey admission")
	}
	if s.reserveSystemDNS() {
		t.Fatal("overlapping survey")
	}
	release()
	if !s.reserveSystemDNS() {
		t.Fatal("unexpected contention")
	}
	defer s.pathGuard.Unlock()
	if s.reserveSurvey("dns-fixture") != nil {
		t.Fatal("survey during handoff")
	}
}
