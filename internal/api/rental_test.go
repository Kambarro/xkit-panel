package api

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestRentalAPI(t *testing.T) {
	s, admin := newAPITestServer(t)
	if err := s.store.UpsertNode(store.Node{ID: "n", Host: "node.example", TunnelCfg: "local-config"}); err != nil {
		t.Fatal(err)
	}
	check := func(rec *httptest.ResponseRecorder, target, id string, expiry int64) {
		t.Helper()
		now := time.Now().UTC()
		date := ""
		if expiry != 0 {
			date = time.Unix(expiry, 0).UTC().Format(time.DateOnly)
		}
		want := map[string]any{"ok": true, "target": target, "id": id, "expiry": float64(expiry), "today": now.Format(time.DateOnly), "date": date, "days": float64(store.RentalDays(now, expiry))}
		var got map[string]any
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &got) != nil || !maps.Equal(got, want) {
			t.Fatalf("HTTP %d: %s want %v", rec.Code, rec.Body, want)
		}
	}
	for _, tc := range []struct{ target, id string }{{"master", ""}, {"node", "n"}} {
		get := func() *httptest.ResponseRecorder {
			return serveAdmin(t, s, "GET", "/api/rental?target="+tc.target+"&id="+tc.id, "", admin)
		}
		post := func(expected int64, value string) *httptest.ResponseRecorder {
			body := fmt.Sprintf(`{"target":%q,"id":%q,"expected":%d,"value":%q}`, tc.target, tc.id, expected, value)
			return serveAdmin(t, s, "POST", "/api/rental", body, admin)
		}
		check(get(), tc.target, tc.id, 0)
		end := time.Now().UTC().AddDate(1, 0, 0).Truncate(24 * time.Hour).Add(24*time.Hour - time.Second)
		check(post(0, end.Format(time.DateOnly)), tc.target, tc.id, end.Unix())
		replies := make(chan *httptest.ResponseRecorder, 2)
		for range 2 {
			go func() { replies <- post(end.Unix(), "+30") }()
		}
		a, b := <-replies, <-replies
		if a.Code == 409 {
			a, b = b, a
		}
		if b.Code != 409 || post(end.Unix(), "+30").Code != 409 {
			t.Fatalf("%s: replay not blocked (%d/%d)", tc.target, a.Code, b.Code)
		}
		extended := end.AddDate(0, 0, 30).Unix()
		check(a, tc.target, tc.id, extended)
		check(get(), tc.target, tc.id, extended)
		check(post(extended, "forever"), tc.target, tc.id, 0)
		check(get(), tc.target, tc.id, 0)
		// Устаревший запрос не должен вычислять продление от нового срока.
		last := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Unix()
		check(post(0, "9999-12-31"), tc.target, tc.id, last)
		if post(0, "+1").Code != 409 || post(last, "+1").Code != 400 {
			t.Errorf("%s: expected stale request conflict and invalid extension rejection", tc.target)
		}
		check(get(), tc.target, tc.id, last)
	}
}

func TestRentalRejectsBadInput(t *testing.T) {
	s, admin := newAPITestServer(t)
	post := func(body string) *httptest.ResponseRecorder {
		return serveAdmin(t, s, "POST", "/api/rental", body, admin)
	}
	for _, body := range []string{
		`{"target":"master","value":"30"}`,
		`{"target":"master","expected":null,"value":"30"}`,
		`{"target":"master","expected":0,"expected":0,"value":"30"}`,
		`{"target":"master","expected":0,"value":"30"}{}`,
		`{"target":"master","id":"n","expected":0,"value":"30"}`,
		`{"target":"node","expected":0,"value":"30"}`,
		`{"target":"other","expected":0,"value":"30"}`,
		`{"target":"master","expected":0,"value":""}`,
		`{"target":"master","expected":0,"value":"+0"}`,
	} {
		if w := post(body); w.Code != 400 {
			t.Errorf("%s: %d", body, w.Code)
		}
	}
	if w := post(`{"target":"node","id":"missing","expected":0,"value":"30"}`); w.Code != 404 {
		t.Errorf("missing node: %d", w.Code)
	}
	if w := serveAdmin(t, s, "GET", "/api/rental?target=node&id=missing", "", admin); w.Code != 404 {
		t.Errorf("GET missing node: %d", w.Code)
	}
	if _, err := s.store.DB().Exec(`CREATE TRIGGER reject_rental BEFORE INSERT ON settings BEGIN SELECT RAISE(ABORT,'private-error'); END`); err != nil {
		t.Fatal(err)
	}
	if w := post(`{"target":"master","id":"","expected":0,"value":"30"}`); w.Code != 500 || strings.Contains(w.Body.String(), "private-error") || s.store.GetSetting("master_expiry", "missing") != "missing" {
		t.Fatalf("write failure: HTTP %d: %s", w.Code, w.Body)
	}
	if _, err := s.store.DB().Exec(`DROP TABLE settings`); err != nil {
		t.Fatal(err)
	}
	if w := serveAdmin(t, s, "GET", "/api/rental?target=master", "", admin); w.Code != 500 {
		t.Errorf("unavailable settings: %d", w.Code)
	}
}

func TestRentalOwnerOnly(t *testing.T) {
	s, admin := newAPITestServer(t)
	key := createKeyNamed(t, s, admin, "rental", "full")
	const body = `{"target":"master","id":"","expected":0,"value":"30"}`
	for _, method := range []string{"GET", "POST"} {
		path := "/api/rental?target=master"
		if w := serveAdmin(t, s, method, path, body, nil); w.Code != 401 {
			t.Errorf("anonymous %s: %d", method, w.Code)
		}
		if w := serveWithKey(t, s, method, path, key, admin); w.Code != 403 {
			t.Errorf("full key %s: %d", method, w.Code)
		}
	}
	for _, tc := range []struct {
		header, value string
		want          int
	}{{"Origin", "https://other.example", 403}, {"Content-Type", "text/plain", 415}} {
		w := serveAdmin(t, s, "POST", "/api/rental", body, func(r *http.Request) { admin(r); r.Header.Set(tc.header, tc.value) })
		if w.Code != tc.want {
			t.Errorf("%s: %d", tc.header, w.Code)
		}
	}
	if _, err := s.store.DB().Exec(`UPDATE admins SET must_change=1`); err != nil {
		t.Fatal(err)
	}
	if w := serveAdmin(t, s, "GET", "/api/rental?target=master", "", admin); w.Code != 403 || s.store.MasterExpiry() != 0 {
		t.Errorf("must change: %d", w.Code)
	}
}
