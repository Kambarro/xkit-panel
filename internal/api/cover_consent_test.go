package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

type coverConsentSnapshot struct {
	Tag  string `json:"tag"`
	Port int    `json:"port"`
	ID   string `json:"cover_id"`
}

func readCoverSnapshot(t *testing.T, s *Server, owner func(*http.Request), m *coverMachine) coverConsentSnapshot {
	t.Helper()
	list := serveAdmin(t, s, "GET", "/api/inbounds", "", owner)
	get := serveAdmin(t, s, "GET", "/api/inbounds/get?tag=h2", "", owner)
	var rows []coverConsentSnapshot
	var row coverConsentSnapshot
	if list.Code != 200 || get.Code != 200 || json.Unmarshal(list.Body.Bytes(), &rows) != nil || json.Unmarshal(get.Body.Bytes(), &row) != nil || row.Tag != "h2" {
		t.Fatal("cannot read inbound snapshot")
	}
	if list.Header().Get("Cache-Control") != "no-store" || get.Header().Get("Cache-Control") != "no-store" {
		t.Error("cacheable publication proof")
	}
	for _, id := range []string{m.siteID, m.ruleID} {
		if id != "" && (strings.Contains(list.Body.String(), id) || strings.Contains(get.Body.String(), id)) {
			t.Fatal("exposed ownership marker")
		}
	}
	for _, item := range rows {
		if item == row {
			return row
		}
	}
	t.Fatal("inconsistent list and editor")
	return coverConsentSnapshot{}
}

func (v coverConsentSnapshot) body(path string) string {
	fields := map[string]any{"tag": v.Tag}
	if path == "update" {
		fields["port"] = 15443
	}
	if path == "toggle" {
		fields["enabled"] = false
	}
	if v.Port != 0 {
		fields["original_port"] = v.Port
	}
	if v.ID != "" {
		fields["cover_id"] = v.ID
	}
	b, _ := json.Marshal(fields)
	return string(b)
}

func TestCoverConsentRepeatEnable(t *testing.T) {
	s, m, owner := coverFixture(t)
	s.xray = startTestXray(t)
	if err := s.xray.Close(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	coverJob(t, s, coverHTTP(s, owner, "POST", "", coverBody(coverGet(t, s, owner))), "applied")
	m.live = false
	w := serveAdmin(t, s, "POST", "/api/inbounds/toggle", `{"tag":"h2","enabled":true}`, owner)
	if w.Code != 500 || !strings.Contains(w.Body.String(), "AddInbound:") {
		t.Fatalf("expected gRPC failure: %d %s", w.Code, w.Body)
	}
	ib, err := s.store.GetInbound("h2")
	if err != nil || ib == nil || !ib.Enabled {
		t.Fatal("repeat enable disabled the existing inbound")
	}
	v := coverGet(t, s, owner)
	if v.State != "unknown" || !v.Available || !v.Enabled || v.Key == "" {
		t.Fatal("withdrawal unavailable")
	}
	coverJob(t, s, coverHTTP(s, owner, "POST", "", coverBody(v)), "applied")
	if m.web != "absent" || m.fw != "missing" {
		t.Fatal("site not withdrawn")
	}
}

func TestCoverConsent(t *testing.T) {
	for _, path := range []string{"toggle", "delete", "update"} {
		for _, mode := range []string{"missing", "wrong-port", "no-port", "no-id", "new-site", "recreated", "moved", "no-site"} {
			t.Run(path+"/"+mode, func(t *testing.T) {
				s, m, owner := coverFixture(t)
				t.Setenv("PATH", t.TempDir())
				change := func(port int) {
					t.Helper()
					w := coverHTTP(s, owner, "GET", "?tag=h2", "")
					var v coverView
					if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Port != port || !v.Available {
						t.Fatal("bad preview")
					}
					coverJob(t, s, coverHTTP(s, owner, "POST", "", coverBody(v)), "applied")
				}
				if mode != "new-site" && mode != "no-site" {
					change(10443)
				}
				old := readCoverSnapshot(t, s, owner, m)
				switch mode {
				case "missing", "no-site":
					old.Port, old.ID = 0, ""
				case "wrong-port":
					old.Port++
				case "no-port":
					old.Port = 0
				case "no-id":
					old.ID = ""
				case "new-site":
					change(10443)
				case "recreated", "moved":
					change(10443)
					port := old.Port
					if mode == "moved" {
						port++
						if w := serveAdmin(t, s, "POST", "/api/inbounds/update", fmt.Sprintf(`{"tag":"h2","port":%d}`, port), owner); w.Code != 200 {
							t.Fatal(w.Code)
						}
					}
					change(port)
				}
				current := readCoverSnapshot(t, s, owner, m)
				writes := len(m.writes)
				w := serveAdmin(t, s, "POST", "/api/inbounds/"+path, old.body(path), owner)
				if mode == "no-site" {
					if w.Code != 200 || len(m.writes) != 0 {
						t.Fatal("legacy request refused without a site")
					}
					return
				}
				ib, err := s.store.GetInbound("h2")
				if w.Code != http.StatusConflict || err != nil || ib == nil || !ib.Enabled || ib.Port != current.Port || len(m.writes) != writes || m.web != "ready" || m.fw != "owned" {
					t.Fatalf("stale consent: status %d, writes %v", w.Code, m.writes)
				}
				if current.ID == "" || (mode == "moved" || mode == "recreated") && (old.ID == "" || current.ID == old.ID) || readCoverSnapshot(t, s, owner, m) != current {
					t.Fatal("missing, reused or changed publication fingerprint")
				}
			})
		}
	}
}
