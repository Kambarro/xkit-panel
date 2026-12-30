package clientsapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
)

func cardAPI(t *testing.T) *API {
	t.Helper()
	st, err := store.Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return NewDeps(Deps{Store: st, XrayAvailable: func() bool { return false }, Exec: func(q string, args ...any) error { _, err := st.DB().Exec(q, args...); return err }})
}

func TestCardAutoRenewReceipt(t *testing.T) {
	a := cardAPI(t)
	const email = "family@xkit.local"
	if err := a.Store.UpsertClient(store.Client{Email: email, UUID: "fixture", SubID: "test"}); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{`"mode":"days","days":12,"reset_traffic":true`, `"mode":"none","days":0,"reset_traffic":false`} {
		w := httptest.NewRecorder()
		a.SetAutoRenew(w, httptest.NewRequest("POST", "/api/clients/autorenew", strings.NewReader(`{"email":"family@xkit.local",`+data+`}`)))
		var receipt struct {
			OK    bool   `json:"ok"`
			Mode  string `json:"mode"`
			Days  int    `json:"days"`
			Reset *bool  `json:"reset_traffic"`
		}
		saved := a.Store.GetAutoRenew(email)
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &receipt) != nil || !receipt.OK || receipt.Mode != saved.Mode || receipt.Days != saved.Days || receipt.Reset == nil || *receipt.Reset != saved.ResetTraffic {
			t.Errorf("renewal receipt does not match stored settings for %s", data)
		}
	}
}

func TestCardExpertLimitsAreAtomic(t *testing.T) {
	a := cardAPI(t)
	// An expert limit cannot be written separately: reject an incomplete insert.
	_, err := a.Store.DB().Exec(`CREATE TRIGGER require_limits BEFORE INSERT ON clients
	 WHEN NEW.hwid_limit!=3 OR NEW.note!='fixture' BEGIN SELECT RAISE(ABORT,'incomplete client');END`)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	a.CreateClient(w, httptest.NewRequest("POST", "/api/clients/create", strings.NewReader(`{"email":"expert","hwid_limit":3,"note":"fixture"}`)))
	if w.Code != 200 || a.Store.ClientHWIDLimit("expert@xkit.local") != 3 {
		t.Fatal("limit and comment must be applied on insert")
	}
}

func TestCardAnyBeforeNodes(t *testing.T) {
	a := cardAPI(t)
	st := a.Store
	w := httptest.NewRecorder()
	a.CreateClient(w, httptest.NewRequest("POST", "/api/clients/create", strings.NewReader(`{"email":"family"}`)))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	const email = "family@xkit.local"
	cl, err := st.GetClient(email)
	if err != nil || cl == nil || cl.Country != "any" || cl.Expiry != 0 || cl.QuotaBytes != 0 || st.ClientHWIDLimit(email) != 0 || st.GetAutoRenew(email).Mode != "none" {
		t.Fatal("name-only creation must be unlimited, Any, no auto-renewal")
	}
	b := balancer.New(st, nil)
	for i, want := range []string{"", "nl", "de"} {
		if i > 0 {
			if err := st.UpsertNode(store.Node{ID: want, Name: want, Country: strings.ToUpper(want), Host: want + ".invalid", Enabled: true, Health: "alive", Priority: 3 - i}); err != nil {
				t.Fatal(err)
			}
		}
		if err := a.ProvisionClientAccess(t.Context(), email); err != nil {
			t.Fatal(err)
		}
		got, _ := st.GetClient(email)
		if got == nil || got.Country != "any" || got.UUID != cl.UUID || got.SubID != cl.SubID {
			t.Fatal("implicit country pin or credential rotation")
		}
		n, err := b.PickNode(got.Country, nil)
		if err != nil || want == "" && n != nil || want != "" && (n == nil || n.ID != want) {
			t.Fatalf("wrong auto selection for %d nodes", i)
		}
	}
}

func TestCardEditNeverEnablesAccess(t *testing.T) {
	for _, field := range []string{`"quota_gb":50`, `"days_left":12`, `"no_expiry":true`, `"reset_used":true`} {
		t.Run(field, func(t *testing.T) {
			a := cardAPI(t)
			c := store.Client{Email: "paused@xkit.local", UUID: "test", SubID: "demo", Enabled: false, Expiry: 123, QuotaBytes: 1024, UsedBytes: 55}
			if err := a.Store.UpsertClient(c); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			a.RenewClient(w, httptest.NewRequest("POST", "/api/clients/renew", strings.NewReader(`{"email":"paused@xkit.local","settings_only":true,`+field+`}`)))
			got, err := a.Store.GetClient(c.Email)
			if w.Code != 200 || err != nil || got == nil || got.Enabled || got.UUID != c.UUID || got.SubID != c.SubID {
				t.Fatal("editing or resetting must not grant access")
			}
			if strings.Contains(field, "reset_used") {
				var periods int
				if err := a.Store.DB().QueryRow(`SELECT COUNT(*) FROM quota_period WHERE email=?`, c.Email).Scan(&periods); err != nil || got.UsedBytes != 0 || periods != 1 {
					t.Fatal("missing reset baseline")
				}
			} else if got.UsedBytes != c.UsedBytes {
				t.Fatal("edit reset traffic")
			}
			if strings.Contains(field, "quota_gb") {
				if got.QuotaBytes != 50<<30 {
					t.Fatal("quota not saved")
				}
			} else if got.QuotaBytes != c.QuotaBytes {
				t.Fatal("unrelated quota changed")
			}
			if strings.Contains(field, "days_left") {
				if got.Expiry <= 123 {
					t.Fatal("duration not saved")
				}
			} else if strings.Contains(field, "no_expiry") {
				if got.Expiry != 0 {
					t.Fatal("expiry not removed")
				}
			} else if got.Expiry != c.Expiry {
				t.Fatal("unrelated expiry changed")
			}
		})
	}
}

func TestCardRemovedUserNotSaved(t *testing.T) {
	a := cardAPI(t)
	for _, path := range []string{"hwid", "autorenew"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/", strings.NewReader(`{"email":"missing@xkit.local","limit":2,"mode":"monthly"}`))
		if path == "hwid" {
			a.SetHWIDLimit(w, r)
		} else {
			a.SetAutoRenew(w, r)
		}
		if w.Code < 400 {
			t.Errorf("%s reported success for missing user", path)
		}
	}
}
func TestCardDisabledProtocolsStayOffline(t *testing.T) {
	a := cardAPI(t)
	st := a.Store
	if err := st.UpsertClient(store.Client{Email: "paused@xkit.local", UUID: "test", SubID: "demo", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertInbound(store.Inbound{Tag: "fixture", Port: 23001, Protocol: "vless", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	a.XrayAvailable = func() bool { return true }
	a.UserProto = func(string) bool { return true }
	a.XrayAddUserProto = func(context.Context, string, string, string, string, string) error {
		t.Fatal("gave a disabled client live access")
		return nil
	}
	w := httptest.NewRecorder()
	a.SetClientProtocols(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"email":"paused@xkit.local","protocols":["fixture"]}`)))
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
}

func TestCardNoCombinedReset(t *testing.T) {
	a := cardAPI(t)
	if err := a.Store.UpsertClient(store.Client{Email: "paused@xkit.local", UUID: "test", SubID: "demo", UsedBytes: 5}); err != nil {
		t.Fatal(err)
	}
	for _, payload := range []string{`"reset_used":true,"quota_gb":10`, `"days_left":15,"reset_used":true`, `"quota_gb":null`, `"expiry_days":5`} {
		w := httptest.NewRecorder()
		a.RenewClient(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"email":"paused@xkit.local","settings_only":true,`+payload+`}`)))
		if w.Code != 400 {
			t.Fatalf("unexpected %d for %s", w.Code, payload)
		}
	}
}

func TestCardAutoRenewAction(t *testing.T) {
	a := cardAPI(t)
	const email = "test@example.org"
	const last = int64(1800000000)
	period := store.NextRenewTime("daily", 30, last)
	if err := a.Store.UpsertClient(store.Client{Email: email, UUID: "u", SubID: "s", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		expiry, anchor int64
		reset          bool
		next           int64
		action         string
	}{
		{last + 60, last, true, last + 60, "renew"},
		{period + 60, last, true, period, "reset"},
		{period + 60, last, false, period + 60, "renew"},
		{period, last, true, period, "renew_reset"},
		{period, 0, true, period, "renew_reset"},
		{0, last, true, period, "reset"},
		{0, last, false, 0, ""},
	} {
		if _, err := a.Store.DB().Exec(`UPDATE clients SET expiry=?,last_renew_at=?`, tc.expiry, tc.anchor); err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(map[string]any{"email": email, "mode": "daily", "days": 30, "reset_traffic": tc.reset})
		if err != nil {
			t.Fatal(err)
		}
		post, get := httptest.NewRecorder(), httptest.NewRecorder()
		a.SetAutoRenew(post, httptest.NewRequest("POST", "/api/clients/autorenew", strings.NewReader(string(body))))
		a.GetAutoRenew(get, httptest.NewRequest("GET", "/api/clients/autorenew?email="+email, nil))
		for _, w := range []*httptest.ResponseRecorder{post, get} {
			var got struct {
				Next   *int64 `json:"next_renew"`
				Action string `json:"next_action"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Next == nil || *got.Next != tc.next || got.Action != tc.action {
				t.Errorf("want %s at %d, got %d: %s", tc.action, tc.next, w.Code, w.Body)
			}
		}
		if due, err := a.Store.ClientsDueForRenewal(period); err != nil || (len(due) == 1) != (tc.next > 0 && tc.next <= period) {
			t.Errorf("unexpected due at period: %+v %v", due, err)
		}
	}
}

func TestCardAutoRenewSchedule(t *testing.T) {
	a := cardAPI(t)
	const email = "test@example.org"
	const expiry = int64(1800000000)
	if err := a.Store.UpsertClient(store.Client{Email: email, UUID: "u", SubID: "s"}); err != nil {
		t.Fatal(err)
	}
	last := expiry - 60
	period := store.NextRenewTime("daily", 30, last)
	for _, tc := range []struct {
		name, mode         string
		enabled, reset     bool
		expiry, last, want int64
	}{
		{"first", "monthly", true, false, expiry, 0, expiry},
		{"late-tick", "daily", true, true, expiry, last, expiry},
		{"period", "daily", true, true, period + 86400, last, period},
		{"no-anchor", "monthly", true, true, 0, 0, 0},
		{"unlimited", "daily", true, false, 0, last, 0},
		{"period-only", "daily", true, true, 0, last, period},
		{"disabled", "daily", false, true, expiry, last, 0},
		{"off", "none", true, true, expiry, last, 0},
		{"invalid", "other", true, true, expiry, last, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := a.Store.DB().Exec(`UPDATE clients SET enabled=?,autorenew_mode=?,autorenew_reset_traffic=?,expiry=?,last_renew_at=?`, tc.enabled, tc.mode, tc.reset, tc.expiry, tc.last); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			a.GetAutoRenew(w, httptest.NewRequest("GET", "/api/clients/autorenew?email="+email, nil))
			var got struct {
				store.AutoRenew
				Next   *int64 `json:"next_renew"`
				Expiry int64  `json:"expiry"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Next == nil || *got.Next != tc.want || got.Expiry != tc.expiry || got.AutoRenew != a.Store.GetAutoRenew(email) {
				t.Fatalf("want next=%d got %d: %s", tc.want, w.Code, w.Body)
			}
			for _, cutoff := range []int64{tc.want - 1, tc.want, period + 86400} {
				due, err := a.Store.ClientsDueForRenewal(cutoff)
				if err != nil || (len(due) == 1) != (tc.want > 0 && cutoff >= tc.want) {
					t.Fatalf("GET and processing disagree at %d: %v %v", cutoff, due, err)
				}
			}
		})
	}
}
