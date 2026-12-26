package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func ipRequest(h http.Handler, path, body string) *httptest.ResponseRecorder {
	method := "GET"
	if body != "" {
		method = "POST"
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w
}

func TestIPControlPolicy(t *testing.T) {
	st := testStoreAPI(t)
	h := NewServer(st, nil, "test", "test.local").Router()
	policy := func(body string, code int) map[string]any {
		t.Helper()
		w := ipRequest(h, "/api/balancer/settings", body)
		if w.Code != code {
			t.Fatalf("%q: %d %s", body, w.Code, w.Body)
		}
		if code != 200 {
			return nil
		}
		var data map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		if body != "" {
			return data["settings"].(map[string]any)
		}
		return data
	}
	d := policy("", 200)
	if d["ip_control"] != false || d["recommended"].(map[string]any)["ip_control"] != false {
		t.Errorf("default/recommended: %v", d)
	}
	// An old installation can have limits only on disabled accounts.
	if err := st.UpsertClient(store.Client{Email: "old", UUID: "old", SubID: "old"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetClientIPLimit("old", 3); err != nil {
		t.Fatal(err)
	}
	if d = policy("", 200); d["ip_control"] != true || d["recommended"].(map[string]any)["ip_control"] != false {
		t.Errorf("legacy: %v", d)
	}
	if d = policy(`{"probe_sec":21}`, 200); d["ip_control"] != true {
		t.Errorf("partial update: %v", d)
	}
	for _, body := range []string{`{"ip_control":null}`, `{"ip_control":"true"}`, `{"ip_control":1}`} {
		policy(body, 400)
	}
	if d = policy(`{"ip_control":false}`, 200); d["ip_control"] != false || d["probe_sec"] != 21.0 {
		t.Fatal(d)
	}
	policy(`{"ip_window_sec":44}`, 200)
	if d = policy("", 200); d["ip_control"] != false || st.ClientIPLimit("old") != 3 {
		t.Fatal(d)
	}
	policy(`{"ip_control":true}`, 200)
	if d = policy("", 200); d["ip_control"] != true || d["ip_window_sec"] != 44.0 {
		t.Fatal(d)
	}
	if _, err := st.DB().Exec(`CREATE TRIGGER ignore_ip BEFORE UPDATE ON settings WHEN NEW.key='bal_ip_control' BEGIN SELECT RAISE(IGNORE); END`); err != nil {
		t.Fatal(err)
	}
	policy(`{"ip_control":false,"probe_sec":22}`, 500)
	if d = policy("", 200); d["ip_control"] != true || d["probe_sec"] != 21.0 {
		t.Fatal("partial write", d)
	}
}

func TestIPControlClientRows(t *testing.T) {
	st := testStoreAPI(t)
	h := NewServer(st, nil, "test", "test.local").Router()
	for _, id := range []string{"a", "b"} {
		if err := st.UpsertClient(store.Client{Email: id, UUID: id, SubID: id}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetClientIPLimit("b", 3); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{true, false} {
		if !enabled && ipRequest(h, "/api/balancer/settings", `{"ip_control":false}`).Code != 200 {
			t.Fatal("disable")
		}
		w := ipRequest(h, "/api/clients", "")
		var rows []map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rows) != nil || len(rows) != 2 {
			t.Fatalf("clients: %d %s", w.Code, w.Body)
		}
		for i, limit := range []float64{0, 3} {
			if rows[i]["ip_control"] != enabled || rows[i]["ip_limit"] != limit {
				t.Errorf("row %d: control=%v limit=%v", i, rows[i]["ip_control"], rows[i]["ip_limit"])
			}
		}
	}
}

func TestIPControlLimitReceipt(t *testing.T) {
	st := testStoreAPI(t)
	h := NewServer(st, nil, "test", "test.local").Router()
	if err := st.UpsertClient(store.Client{Email: "a", UUID: "a", SubID: "a"}); err != nil {
		t.Fatal(err)
	}
	post := func(body string, code int, want int) {
		t.Helper()
		w := ipRequest(h, "/api/clients/ip-limit", body)
		if w.Code != code || st.ClientIPLimit("a") != want {
			t.Errorf("%s: %d %s, stored=%d want %d", body, w.Code, w.Body, st.ClientIPLimit("a"), want)
		}
		if code == 409 && !strings.Contains(w.Body.String(), "IP") {
			t.Errorf("missing explanation: %s", w.Body)
		}
		if code == 200 {
			var data map[string]any
			if json.Unmarshal(w.Body.Bytes(), &data) != nil || data["email"] != "a" || data["ok"] != true || data["ip_limit"] != float64(want) {
				t.Errorf("invalid receipt: %s", w.Body)
			}
		}
	}
	post(`{"email":"a","limit":4}`, 409, 0)
	if w := ipRequest(h, "/api/clients/hwid-limit", `{"email":"a","limit":2}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	if w := ipRequest(h, "/api/balancer/settings", `{"ip_control":true}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	post(`{"email":"a","limit":4}`, 200, 4)
	for _, body := range []string{`{"email":"a"}`, `{"email":"a","limit":null}`, `{"email":"a","limit":-1}`, `{"email":"a","limit":0} {}`} {
		post(body, 400, 4)
	}
	post(`{"email":"missing","limit":1}`, 404, 4)
	if w := ipRequest(h, "/api/balancer/settings", `{"ip_control":false}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	post(`{"email":"a","limit":1}`, 409, 4)
	post(`{"email":"a","limit":0}`, 409, 4)
	if w := ipRequest(h, "/api/balancer/settings", `{"ip_control":true}`); w.Code != 200 {
		t.Fatal(w.Body)
	}
	post(`{"email":"a","limit":0}`, 200, 0)
	if st.ClientHWIDLimit("a") != 2 {
		t.Fatal("HWID changed")
	}
	if _, err := st.DB().Exec(`CREATE TRIGGER alter_limit AFTER UPDATE OF ip_limit ON clients WHEN NEW.ip_limit=6
 BEGIN UPDATE clients SET ip_limit=2 WHERE email=NEW.email; END`); err != nil {
		t.Fatal(err)
	}
	post(`{"email":"a","limit":6}`, 500, 0)
	if _, err := st.DB().Exec(`CREATE TRIGGER disable_ip BEFORE UPDATE OF ip_limit ON clients
		BEGIN UPDATE settings SET value='0' WHERE key='bal_ip_control'; END`); err != nil {
		t.Fatal(err)
	}
	post(`{"email":"a","limit":5}`, 409, 0)
	var count int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind='client_ip'`).Scan(&count); err != nil || count != 2 {
		t.Fatalf("success events: %d, %v", count, err)
	}
}

func TestIPControlConcurrentDisable(t *testing.T) {
	st := testStoreAPI(t)
	h := NewServer(st, nil, "test", "test.local").Router()
	if err := st.UpsertClient(store.Client{Email: "a", UUID: "a", SubID: "a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`CREATE TRIGGER guard_off BEFORE UPDATE OF ip_limit ON clients
 WHEN (SELECT value FROM settings WHERE key='bal_ip_control')='0'
 BEGIN SELECT RAISE(ABORT,'write while disabled'); END`); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if w := ipRequest(h, "/api/balancer/settings", `{"ip_control":true}`); w.Code != 200 {
			t.Fatal(w.Body)
		}
		start := make(chan struct{})
		done := make(chan int, 4)
		for range 4 {
			go func() { <-start; done <- ipRequest(h, "/api/clients/ip-limit", `{"email":"a","limit":2}`).Code }()
		}
		close(start)
		if w := ipRequest(h, "/api/balancer/settings", `{"ip_control":false}`); w.Code != 200 {
			t.Error(w.Body)
		}
		for range 4 {
			if status := <-done; status != 200 && status != 409 {
				t.Errorf("racing request: %d", status)
			}
		}
		if w := ipRequest(h, "/api/clients/ip-limit", `{"email":"a","limit":3}`); w.Code != 409 {
			t.Fatalf("after disable: %d %s", w.Code, w.Body)
		}
	}
}

func TestIPControlClearLegacyLimit(t *testing.T) {
	st := testStoreAPI(t)
	h := NewServer(st, nil, "test", "test.local").Router()
	if err := st.UpsertClient(store.Client{Email: "a", UUID: "a", SubID: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetClientIPLimit("a", 1); err != nil {
		t.Fatal(err)
	}
	if w := ipRequest(h, "/api/clients/ip-limit", `{"email":"a","limit":0}`); w.Code != 200 || st.ClientIPLimit("a") != 0 {
		t.Fatal(w.Body)
	}
	w := ipRequest(h, "/api/balancer/settings", "")
	var d map[string]any
	if json.Unmarshal(w.Body.Bytes(), &d) != nil || d["ip_control"] != true {
		t.Fatal("clearing one limit must not disable the global policy")
	}
}
