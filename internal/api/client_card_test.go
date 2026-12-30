package api

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
)

func TestCardFirstClientAny(t *testing.T) {
	s := NewServer(testStoreAPI(t), nil, "test", "test.invalid")
	state := setupProgress{Step: 1, Revision: 1, Selected: []string{"reality"}}
	if err := s.provisionFirst(t.Context(), &state); err != nil {
		t.Fatal(err)
	}
	cl, err := s.store.GetClient(firstEmail)
	if err != nil || cl == nil || cl.Country != "any" {
		t.Fatal("first subscription must follow Any even before nodes exist")
	}
}

func TestCardSubscriptionQR(t *testing.T) {
	s, _ := firstSetupFixture(t, "reality")
	w := httptest.NewRecorder()
	s.clientSubscription(w, httptest.NewRequest("GET", "/api/subscription?email=admin%40xkit.local&qr=1", nil))
	var d struct {
		URL    string   `json:"subscription_url"`
		QR     string   `json:"subscription_qr"`
		Links  []string `json:"links"`
		Images []string `json:"link_qrs"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil || len(d.Links) == 0 || len(d.Images) != len(d.Links) || w.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatal("missing private client QR response")
	}
	want, err := httpx.QRDataURL(d.URL)
	if err != nil || want != d.QR {
		t.Fatal("not a subscription QR")
	}
	for i, link := range d.Links {
		qr, err := httpx.QRDataURL(link)
		if err != nil || qr != d.Images[i] || qr == d.QR {
			t.Fatal("profile QR does not match")
		}
	}
}

func TestCardSquadConcurrentTariffChange(t *testing.T) {
	for _, change := range []string{`quota_gb=25`, `hwid_limit=5`, `expiry_days=10`, `country='NL'`, `autorenew_mode='monthly'`, `inbounds='["other"]'`} {
		t.Run(change, func(t *testing.T) {
			s := cardSquadFixture(t)
			// Force the edit after reading the tariff but before applying its defaults.
			if _, err := s.store.DB().Exec(`CREATE TRIGGER edit_tariff AFTER UPDATE OF squad_id ON clients
				WHEN NEW.squad_id='kids' BEGIN UPDATE squads SET ` + change + ` WHERE id='kids'; END`); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			s.assignSquad(w, httptest.NewRequest("POST", "/api/squads/assign", strings.NewReader(`{"email":"family@xkit.local","squad_id":"kids"}`)))
			var id string
			var quota int64
			if err := s.store.DB().QueryRow(`SELECT squad_id,quota_bytes FROM clients WHERE email='family@xkit.local'`).Scan(&id, &quota); err != nil {
				t.Fatal(err)
			}
			if w.Code < 400 || id != "" || quota != 99 {
				t.Fatalf("changed tariff: HTTP %d, group %q, quota %d", w.Code, id, quota)
			}
		})
	}
}

func TestCardSquadConcurrentAssignment(t *testing.T) {
	const bulk = `{"emails":["family@xkit.local"],"squad_id":"kids"}`
	t.Run("lock", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := cardSquadFixture(t)
			unlock, err := s.store.LockClientAccess(t.Context(), "family@xkit.local")
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			go s.bulkAssignSquad(w, httptest.NewRequest("POST", "/api/squads/bulk", strings.NewReader(bulk)))
			synctest.Wait()
			if members, err := s.store.SquadClients("kids"); err != nil || len(members) != 0 || w.Body.Len() != 0 {
				t.Errorf("bulk bypassed client lock: %v, %v, %s", members, err, w.Body)
			}
			unlock()
			synctest.Wait()
			cl, err := s.store.GetClient("family@xkit.local")
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"assigned":1`) || err != nil || cl == nil || cl.QuotaBytes != 99 {
				t.Errorf("bulk must only change membership: %s, %v", w.Body, err)
			}
		})
	})
	for _, path := range []string{"assign", "bulk"} {
		for _, tc := range []struct{ change, wantID, wantUUID string }{
			{`UPDATE clients SET squad_id='other'`, "other", "u"},
			{`UPDATE clients SET uuid='new'`, "kids", "new"},
			{`DELETE FROM squads WHERE id='kids'`, "old", "u"},
			{`UPDATE clients SET squad_id=''; DELETE FROM squads WHERE id='kids'`, "", "u"},
		} {
			t.Run(path+"/"+tc.change, func(t *testing.T) {
				s := cardSquadFixture(t)
				if _, err := s.store.DB().Exec(`INSERT INTO squads (id,name) VALUES ('old','Old'),('other','Other');
					UPDATE clients SET squad_id='old';
					CREATE TRIGGER concurrent_edit AFTER UPDATE OF squad_id ON clients
					WHEN NEW.squad_id='kids' BEGIN ` + tc.change + `; END`); err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				if path == "bulk" {
					s.bulkAssignSquad(w, httptest.NewRequest("POST", "/api/squads/bulk", strings.NewReader(bulk)))
				} else {
					s.assignSquad(w, httptest.NewRequest("POST", "/api/squads/assign", strings.NewReader(`{"email":"family@xkit.local","squad_id":"kids"}`)))
				}
				var id, uuid string
				if err := s.store.DB().QueryRow(`SELECT squad_id,uuid FROM clients WHERE email='family@xkit.local'`).Scan(&id, &uuid); err != nil {
					t.Fatal(err)
				}
				if w.Code < 400 || id != tc.wantID || uuid != tc.wantUUID {
					t.Errorf("HTTP %d, group %q, UUID %q", w.Code, id, uuid)
				}
			})
		}
	}
}

func cardSquadFixture(t *testing.T) *Server {
	t.Helper()
	st := testStoreAPI(t)
	if err := st.UpsertClient(store.Client{Email: "family@xkit.local", UUID: "u", SubID: "s", QuotaBytes: 99}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSquad(store.Squad{ID: "kids", Name: "Kids", HWIDLimit: 2, QuotaGB: 12, Autorenew: "none", Inbounds: []string{"kids-a"}}); err != nil {
		t.Fatal(err)
	}
	return NewServer(st, nil, "test", "test.invalid")
}

func TestCardSquadAcknowledgement(t *testing.T) {
	s := cardSquadFixture(t)
	st := s.store
	const email = "family@xkit.local"
	if err := st.DeleteSquad("kids"); err != nil {
		t.Fatal(err)
	}
	set := func() int {
		w := httptest.NewRecorder()
		s.assignSquad(w, httptest.NewRequest("POST", "/api/squads/assign", strings.NewReader(`{"email":"family@xkit.local","squad_id":"kids"}`)))
		return w.Code
	}
	if set() < 400 {
		t.Error("accepted a deleted group")
	}
	if err := st.UpsertSquad(store.Squad{ID: "kids", Name: "Kids", HWIDLimit: 2, QuotaGB: 12, Autorenew: "monthly", Inbounds: []string{"kids-a"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`CREATE TRIGGER reject_days BEFORE UPDATE OF autorenew_mode ON clients BEGIN SELECT RAISE(ABORT,'fixture');END`); err != nil {
		t.Fatal(err)
	}
	if set() < 400 {
		t.Error("group saved despite rejected defaults")
	}
	c, _ := st.GetClient(email)
	_, source := st.EffectiveProtocols(email)
	if c == nil || c.Enabled || c.QuotaBytes != 99 || st.ClientHWIDLimit(email) != 0 || source != "all" {
		t.Error("partial changes on group failure")
	}
	if _, err := st.DB().Exec(`DROP TRIGGER reject_days`); err != nil {
		t.Fatal(err)
	}
	if set() != 200 {
		t.Fatal("group could not be saved")
	}
	c, _ = st.GetClient(email)
	_, source = st.EffectiveProtocols(email)
	if c == nil || c.Enabled || c.QuotaBytes != 12<<30 || st.ClientHWIDLimit(email) != 2 || source != "squad" || st.GetAutoRenew(email).Mode != "monthly" {
		t.Fatal("wrong group defaults")
	}
}

func TestCardSquadRenewalSchedule(t *testing.T) {
	s := cardSquadFixture(t)
	const email = "family@xkit.local"
	if _, err := s.store.DB().Exec(`UPDATE clients SET last_renew_at=1,autorenew_mode='daily',autorenew_reset_traffic=1,used_bytes=42;
		UPDATE squads SET expiry_days=10,autorenew_mode='weekly'`); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/api/squads/assign", nil)
	for _, applyDefaults := range []bool{false, true} {
		if _, err := s.assignClientSquad(r, email, "kids", applyDefaults); err != nil {
			t.Fatal(err)
		}
		ar := s.store.GetAutoRenew(email)
		if !applyDefaults {
			if ar.LastRenewAt != 1 || ar.Mode != "daily" || !ar.ResetTraffic {
				t.Fatalf("bulk changed schedule: %+v", ar)
			}
		} else if ar.LastRenewAt != 0 || ar.Mode != "weekly" || ar.ResetTraffic {
			t.Fatalf("new tariff kept old renewal period: %+v", ar)
		}
		cl, err := s.store.GetClient(email)
		if err != nil || cl == nil || cl.Enabled || cl.UsedBytes != 42 || applyDefaults && cl.Expiry <= 0 {
			t.Fatalf("client=%+v err=%v", cl, err)
		}
	}
}
