package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Fake only the machine boundary. Requests use the real router, owner cookie,
// SQLite, one-time offers, maintenance lock and job receipts.
type coverMachine struct {
	web, fw, siteID, ruleID         string
	live, busy, failOpen, failClose bool
	writes                          []string
}

func (m *coverMachine) checkTarget(ctx context.Context, ib store.Inbound) bool {
	return m.live && ib.Enabled && !ib.Hidden && isHY2SiteInput(&ib)
}
func (m *coverMachine) conflict(port int) bool { return m.busy }
func (m *coverMachine) inspectWeb(ctx context.Context, port int) (string, string, string) {
	return m.web, m.web + "-version", m.siteID
}
func (m *coverMachine) inspectRules(ctx context.Context, port int) (string, string, string) {
	return m.fw, m.fw + "-version", m.ruleID
}
func (m *coverMachine) updateWeb(ctx context.Context, port int, enable bool, stamp, owner string) error {
	if stamp != m.web+"-version" || !enable && owner != m.siteID {
		return errors.New("wrong web stamp")
	}
	m.writes = append(m.writes, fmt.Sprintf("web %d %t", port, enable))
	if enable {
		m.siteID, m.web = owner, "ready"
	} else {
		m.siteID, m.web = "", "absent"
	}
	return nil
}
func (m *coverMachine) refreshWeb(ctx context.Context, port int, stamp, owner string) error {
	if owner != m.siteID || stamp != m.web+"-version" {
		return errCoverChanged
	}
	m.writes = append(m.writes, fmt.Sprintf("reload %d", port))
	return nil
}

func (m *coverMachine) updateRules(ctx context.Context, port int, enable bool, stamp, owner string) error {
	if stamp != m.fw+"-version" || !enable && owner != m.ruleID {
		return errors.New("wrong firewall stamp")
	}
	m.writes = append(m.writes, fmt.Sprintf("fw %d %t", port, enable))
	if enable && m.failOpen || !enable && m.failClose {
		return errors.New("injected failure")
	}
	if enable {
		m.ruleID, m.fw = owner, "owned"
	} else {
		m.ruleID, m.fw = "", "missing"
	}
	return nil
}
func coverFixture(t *testing.T) (*Server, *coverMachine, func(*http.Request)) {
	t.Helper()
	isolateRestoreLock(t)
	s, auth := newAPITestServer(t)
	m := &coverMachine{web: "absent", fw: "missing", live: true}
	s.cover.driver = m
	if err := s.store.SetSetting("expert_mode", "1"); err != nil {
		t.Fatal(err)
	}
	ib := store.Inbound{Tag: "h2", Protocol: "hysteria2", Network: "hysteria", Security: "tls", Enabled: true, Listen: "0.0.0.0", Port: 10443, Settings: "{}", Stream: "{}"}
	if err := s.store.UpsertInbound(ib); err != nil {
		t.Fatal(err)
	}
	return s, m, auth
}
func coverHTTP(s *Server, owner func(*http.Request), method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/api/inbounds/cover"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if owner != nil {
		owner(r)
	}
	w := httptest.NewRecorder()
	s.Router().ServeHTTP(w, r)
	return w
}
func coverGet(t *testing.T, s *Server, owner func(*http.Request)) coverView {
	t.Helper()
	w := coverHTTP(s, owner, "GET", "?tag=h2", "")
	var view coverView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || view.Tag != "h2" || view.Port != 10443 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("preview: %d %+v", w.Code, view)
	}
	return view
}
func coverBody(v coverView) string {
	return fmt.Sprintf(`{"tag":%q,"port":%d,"enabled":%t,"key":%q,"confirm":true}`, v.Tag, v.Port, !v.Enabled, v.Key)
}
func coverJob(t *testing.T, s *Server, w *httptest.ResponseRecorder, want string) {
	t.Helper()
	var j struct {
		ID  string
		Job string `json:"job_id"`
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &j) != nil || j.ID != "@cover" || j.Job == "" || j.Job == j.ID {
		t.Fatalf("expected confirmed result: %d", w.Code)
	}
	for i := 0; i < 1000; i++ {
		r := migrationJobStatus(j.ID, j.Job)
		if r["done"] == true {
			if r["kind"] != "cover" || r["status"] != want {
				t.Fatalf("bad receipt %+v", r)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no receipt")
}
func TestCoverLifecycle(t *testing.T) {
	for _, mode := range []string{"toggle", "delete", "update", "foreign", "failed-close", "existing-allow", "replace-allow"} {
		t.Run(mode, func(t *testing.T) {
			s, m, owner := coverFixture(t)
			t.Setenv("PATH", t.TempDir()) // no host firewall, even on a failed assertion
			if mode == "existing-allow" {
				m.fw = "allowed"
			}
			v := coverGet(t, s, owner)
			coverJob(t, s, coverHTTP(s, owner, "POST", "", coverBody(v)), "applied")
			if mode == "foreign" {
				m.ruleID = "another-owner"
			}
			if mode == "failed-close" {
				m.failClose = true
			}
			if mode == "replace-allow" {
				m.fw, m.ruleID = "allowed", ""
			}
			path := "toggle"
			if mode == "delete" || mode == "update" {
				path = mode
			}
			snapshot := readCoverSnapshot(t, s, owner, m)
			w := serveAdmin(t, s, "POST", "/api/inbounds/"+path, snapshot.body(path), owner)
			ib, err := s.store.GetInbound("h2")
			if err != nil {
				t.Fatal(err)
			}
			if mode == "foreign" || mode == "failed-close" {
				if w.Code == 200 || ib == nil || !ib.Enabled || m.web != "ready" || m.fw != "owned" {
					t.Fatalf("unsafe cleanup %d %v", w.Code, m.writes)
				}
				if mode == "foreign" && len(m.writes) != 2 {
					t.Fatal("foreign rule touched")
				}
				return
			}
			if w.Code != 200 || m.web != "absent" {
				t.Fatalf("cleanup %d: %v", w.Code, m.writes)
			}
			if mode == "existing-allow" || mode == "replace-allow" {
				if m.fw != "allowed" {
					t.Fatal("admin rule changed")
				}
			} else if m.fw != "missing" {
				t.Fatal("leftover TCP rule")
			}
			sites, e := s.readCovers()
			if e != nil || len(sites) != 0 {
				t.Fatal("leftover intent")
			}
			if path == "delete" && ib != nil || path == "toggle" && (ib == nil || ib.Enabled) || path == "update" && (ib == nil || ib.Port != 15443) {
				t.Fatal("inbound not updated")
			}
		})
	}
}

func TestCoverLegacyContract(t *testing.T) {
	s, m, owner := coverFixture(t)
	s.domain = "panel.example"
	s.cover.legacy = func() bool { return true }
	m.web, m.fw, m.ruleID = "legacy", "legacy", "XKIT:camo-hy2-ABC123"
	get := func() coverView {
		w := coverHTTP(s, owner, "GET", "?legacy=1", "")
		var v coverView
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
			t.Fatalf("preview: %d", w.Code)
		}
		return v
	}
	v := get()
	if v.Enabled || v.State != "legacy" || !v.Available || v.Port != 8443 || v.Tag != "" || v.Key == "" {
		t.Fatal("legacy ALLOW is not an enabled static website")
	}
	submit := func(origin string) *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"tag":"","port":8443,"enabled":false,"confirm":true,"key":%q}`, v.Key)
		r := httptest.NewRequest("POST", "https://panel.example/api/inbounds/cover", strings.NewReader(body))
		owner(r)
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		return w
	}
	if w := submit("https://panel.example:8443"); w.Code != 403 {
		t.Fatalf("self-lockout not rejected %d", w.Code)
	}
	coverJob(t, s, submit("https://panel.example"), "applied")
	if v = get(); v.State != "off" || v.Available || len(m.writes) != 1 || m.writes[0] != "fw 8443 false" {
		t.Fatal("old web server was changed or closure not verified")
	}
}

func TestCoverWorkflow(t *testing.T) {
	s, m, owner := coverFixture(t)
	if rows := s.doctorCoverChecks(t.Context()); len(rows) != 0 {
		t.Fatal("UDP only must not require TCP")
	}
	v := coverGet(t, s, owner)
	if !v.Available || v.Enabled || v.State != "off" || v.Key == "" {
		t.Fatal(v)
	}
	body := coverBody(v)
	for _, bad := range []string{strings.Replace(body, "10443", "8443", 1), strings.Replace(body, `"h2"`, `"h3"`, 1), strings.Replace(body, `"confirm":true`, `"confirm":false`, 1), strings.Replace(body, `"enabled":true`, `"enabled":false`, 1)} {
		if w := coverHTTP(s, owner, "POST", "", bad); w.Code < 400 {
			t.Fatal("accepted different request")
		}
	}
	if w := coverHTTP(s, nil, "POST", "", body); w.Code < 400 {
		t.Fatal("unauthenticated write")
	}
	if len(m.writes) != 0 {
		t.Fatal(m.writes)
	}
	coverJob(t, s, coverHTTP(s, owner, "POST", "", body), "applied")
	if w := coverHTTP(s, owner, "POST", "", body); w.Code != 409 {
		t.Fatalf("replay %d", w.Code)
	}
	v = coverGet(t, s, owner)
	if !v.Available || !v.Enabled || v.State != "ready" {
		t.Fatal(v)
	}
	rows := s.doctorCoverChecks(t.Context())
	if len(rows) != 1 || rows[0].ID != "camo_tcp:10443" || rows[0].Status != "ok" {
		t.Fatal(rows)
	}
	m.fw, m.ruleID = "missing", ""
	rows = s.doctorCoverChecks(t.Context())
	if len(rows) != 1 || !rows[0].Fixable || rows[0].Stamp == "" {
		t.Fatal(rows)
	}
	m.live = false
	if s.repairMasterCheck(t.Context(), rows[0]) == nil {
		t.Fatal("changed input")
	}
	m.live = true
	if err := s.repairMasterCheck(t.Context(), rows[0]); err != nil {
		t.Fatal(err)
	}
	v = coverGet(t, s, owner)
	coverJob(t, s, coverHTTP(s, owner, "POST", "", coverBody(v)), "applied")
	if v = coverGet(t, s, owner); v.Enabled || v.State != "off" {
		t.Fatal(v)
	}
	if strings.Join(m.writes, ",") != "web 10443 true,fw 10443 true,reload 10443,fw 10443 true,fw 10443 false,web 10443 false" {
		t.Fatal(m.writes)
	}
}
func TestCoverRefusesDrift(t *testing.T) {
	for _, mode := range []string{"foreign", "unknown", "disabled", "busy", "fail", "admin", "port", "expired", "expert"} {
		t.Run(mode, func(t *testing.T) {
			s, m, owner := coverFixture(t)
			v := coverGet(t, s, owner)
			ib, _ := s.store.GetInbound("h2")
			switch mode {
			case "foreign":
				m.web = "legacy"
			case "unknown":
				m.fw = "unknown"
			case "disabled":
				ib.Enabled = false
				if err := s.store.UpsertInbound(*ib); err != nil {
					t.Fatal(err)
				}
			case "port":
				ib.Port++
				if err := s.store.UpsertInbound(*ib); err != nil {
					t.Fatal(err)
				}
			case "busy":
				m.busy = true
			case "admin":
				m.fw = "allowed"
			case "fail":
				m.failOpen = true
			case "expired":
				s.cover.mu.Lock()
				o := s.cover.offers["h2"]
				o.until = time.Now().Add(-time.Second)
				s.cover.offers["h2"] = o
				s.cover.mu.Unlock()
			case "expert":
				s.store.SetSetting("expert_mode", "")
			}
			w := coverHTTP(s, owner, "POST", "", coverBody(v))
			if w.Code == 202 {
				coverJob(t, s, w, "error")
			} else if w.Code != 409 && w.Code != 403 {
				t.Fatalf("unexpected %d", w.Code)
			}
			if mode == "fail" {
				if m.web != "absent" || m.fw != "missing" || len(m.writes) != 3 {
					t.Fatal(m.writes)
				}
			} else if len(m.writes) != 0 {
				t.Fatal(m.writes)
			}
		})
	}
}
