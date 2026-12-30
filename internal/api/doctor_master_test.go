package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/doctorapi"
)

func TestDoctorRenewalRequiresSameNginx(t *testing.T) {
	for _, tc := range []struct{ name, old, next, companions, config, response string }{
		{"changed source", "other", "new", "", "warn", "ok"},
		{"different update", "old", "other", "", "warn", "ok"},
		{"changed includes", "old", "new", "different", "warn", "ok"},
		{"removed companions", "old", "new", "", "warn", "ok"},
		{"failed config", "old", "new", "", "error", "ok"},
		{"no response", "old", "new", "", "warn", "error"},
		{"unknown response", "old", "new", "", "warn", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &webSite{conf: "old", next: "new"}
			if tc.name == "removed companions" {
				w.covers = &coverLayout{}
			}
			plan := doctorapi.RenewalSite{Old: tc.old, New: tc.next, Companions: tc.companions}
			c := DoctorCheck{ID: "cert_renewal", Status: "warn", Fixable: true, Stamp: "tls", TLSTemplate: true}
			cfg := DoctorCheck{ID: "nginx_config", Status: tc.config, Detail: "original", Fixable: true, Stamp: "web"}
			ng := DoctorCheck{ID: "nginx_response", Status: tc.response, Detail: "probe"}
			rows := []DoctorCheck{ng, cfg}
			mergeRenewalTemplate(&c, plan, w, rows)
			if c.Fixable || c.Stamp != "" || c.RepairHint == nil || rows[0] != ng || rows[1] != cfg {
				t.Fatal("ambiguous nginx evidence replaced or TLS repair offered")
			}
		})
	}
}

func TestDoctorMasterBanMismatchReadOnly(t *testing.T) {
	isolateRestoreLock(t)
	s, owner := newAPITestServer(t)
	// A legacy row must neither get a new key nor authorize a stale action.
	legacy := DoctorCheck{ID: "f2b_bans", Status: "warn", Fixable: true, Stamp: "old", Key: "legacy", FixLabel: "restore"}
	row := s.checkOnce(func() []DoctorCheck { return []DoctorCheck{legacy} }).Checks[0]
	if masterOfferID(legacy.ID) || row.Fixable || row.Repairable || row.Key != "" || row.FixLabel != "" {
		t.Fatal("ban mismatch incorrectly offered as an action")
	}
	snap := &doctorSnapshot{TS: time.Now().Unix(), Checks: []DoctorCheck{legacy}}
	s.doctorLast.Store(snap)
	r := migrationRequest(`{"id":"f2b_bans","key":"legacy","confirm":true}`)
	r.URL.Path = "/api/doctor/fix"
	owner(r)
	w := httptest.NewRecorder()
	s.Router().ServeHTTP(w, r)
	if w.Code != 409 || s.doctorLast.Load() != snap {
		t.Fatalf("obsolete repair was not rejected before dispatch: %d", w.Code)
	}
}

func TestDoctorRejectsUnscopedCover(t *testing.T) {
	isolateRestoreLock(t)
	s, _ := newAPITestServer(t)
	for _, id := range []string{"camo_tcp", "camo_tcp:0", "camo_tcp:08443", "camo_tcp:65536", "camo_tcp:+123", "camo_legacy:8443"} {
		legacy := DoctorCheck{ID: id, Status: "warn", Fixable: true, Stamp: "old", Key: "legacy"}
		row := s.checkOnce(func() []DoctorCheck { return []DoctorCheck{legacy} }).Checks[0]
		if masterOfferID(id) || row.Fixable || row.Key != "" {
			t.Errorf("unexpected repair offer %s", id)
		}
		s.doctorLast.Store(&doctorSnapshot{TS: time.Now().Unix(), Checks: []DoctorCheck{legacy}})
		if _, c := s.doctorOffer(id, "legacy"); c.ID != "" {
			t.Errorf("stale or invalid site action %s", id)
		}
	}
}

func TestDoctorMasterOfferGuard(t *testing.T) {
	isolateRestoreLock(t)
	s, _ := newAPITestServer(t)
	s.domain = "panel.example.org"
	for _, id := range []string{"cert_renewal", "camo_tcp:10443", "nginx_config", "nginx_response", "xray_response"} {
		t.Run(id, func(t *testing.T) {
			row := DoctorCheck{ID: id, Status: "warn", Fixable: true, FixLabel: "test"}
			issue := func() DoctorCheck { return s.checkOnce(func() []DoctorCheck { return []DoctorCheck{row} }).Checks[0] }
			if c := issue(); c.Key != "" || c.Fixable {
				t.Fatal("action without private evidence")
			}
			row.Stamp = "private-evidence"
			if id == "cert_renewal" {
				row.Domain = s.domain
			}
			current := issue()
			raw, err := json.Marshal(current)
			if err != nil || current.Key == "" || strings.Contains(string(raw), row.Stamp) {
				t.Fatal("bad evidence isolation")
			}
			if _, c := s.doctorOffer(id, current.Key); c.Stamp != row.Stamp {
				t.Fatal("missing current offer")
			}
			s.doctorLast.Load().TS = time.Now().Add(-6 * time.Minute).Unix()
			if _, c := s.doctorOffer(id, current.Key); c.ID != "" {
				t.Fatal("expired master action")
			}
			row.NodeID = "node"
			if issue().Key != "" {
				t.Fatal("node scoped master action")
			}
			row.NodeID = ""
			row.Domain = "other.example.org"
			if issue().Key != "" {
				t.Fatal("mismatched domain")
			}
		})
	}
}

func TestDoctorMasterNoUntrustedWrite(t *testing.T) {
	isolateRestoreLock(t)
	s, owner := newAPITestServer(t)
	c := s.checkOnce(func() []DoctorCheck { return []DoctorCheck{{ID: "backup", Status: "warn", Fixable: true}} }).Checks[0]
	for _, test := range []struct {
		body, origin string
		want         int
	}{
		{`{"id":"cert_renewal","confirm":true,"key":"` + c.Key + `"}`, "", 409},
		{`{"id":"cert_renewal","confirm":true,"key":"` + c.Key + `","domain":"other.example"}`, "", 400},
		{`{"id":"camo_tcp","confirm":false}`, "", 400},
		{`{"id":"camo_tcp","confirm":true}`, "https://other.invalid", 403},
	} {
		r := migrationRequest(test.body)
		r.URL.Path = "/api/doctor/fix"
		owner(r)
		if test.origin != "" {
			r.Header.Set("Origin", test.origin)
		}
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		if w.Code != test.want {
			t.Fatalf("want %d got %d", test.want, w.Code)
		}
	}
	data, err := json.Marshal(s.doctorLast.Load())
	if err != nil || !strings.Contains(string(data), c.Key) {
		t.Fatal("refusal consumed unrelated offer")
	}
	if _, got := s.doctorOffer("backup", c.Key); got.ID != "backup" {
		t.Fatal("old actions broken")
	}
	s.doctorLast.Load().TS = time.Now().Add(-2 * time.Hour).Unix()
	if _, got := s.doctorOffer("backup", c.Key); got.ID != "" {
		t.Fatal("expired offer accepted")
	}
}
