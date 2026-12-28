package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kambarro/xkit-panel/internal/notify"
)

func configureWebhook(s *Server, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.webhookConfigure(w, httptest.NewRequest("POST", "/api/webhook", strings.NewReader(body)))
	return w
}

// Generic settings must not undo the redaction in GET /api/webhook.
func TestWebhookSettingsArePrivate(t *testing.T) {
	s := &Server{store: testStoreAPI(t)}
	for _, key := range []string{"webhook_url", "webhook_secret"} {
		if err := s.store.SetSetting(key, "fixture"); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.getSettings(w, httptest.NewRequest("GET", "/api/settings?key="+key, nil))
		if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "fixture") {
			t.Errorf("unexpected disclosure via settings: %s HTTP %d", key, w.Code)
		}
	}
}

func TestWebhookAtomicSave(t *testing.T) {
	for name, setup := range map[string]string{
		"read-only":      `PRAGMA query_only=ON`,
		"secret refused": `CREATE TRIGGER reject BEFORE UPDATE ON settings WHEN NEW.key='webhook_secret' BEGIN SELECT RAISE(ABORT,'private-error'); END`,
		"filter ignored": `CREATE TRIGGER reject BEFORE UPDATE ON settings WHEN NEW.key='webhook_events' BEGIN SELECT RAISE(IGNORE); END`,
		"audit ignored":  `CREATE TRIGGER reject BEFORE INSERT ON events WHEN NEW.kind='webhook_config' BEGIN SELECT RAISE(IGNORE); END`,
		"commit refused": `CREATE TABLE parent(id INTEGER PRIMARY KEY); CREATE TABLE child(parent INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER reject AFTER UPDATE ON settings WHEN NEW.key='webhook_url' BEGIN INSERT INTO child(parent) VALUES(123); END`,
	} {
		t.Run(name, func(t *testing.T) {
			st := testStoreAPI(t)
			s := &Server{store: st}
			previous := map[string]string{"webhook_url": "https://example.invalid/previous", "webhook_secret": "previous", "webhook_events": "client,nodes"}
			for k, v := range previous {
				if err := st.SetSetting(k, v); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := st.DB().Exec(setup); err != nil {
				t.Fatal(err)
			}
			w := configureWebhook(s, `{"url":"https://example.invalid/private-url","secret":"private-key","events":"node_down"}`)
			if w.Code < 500 || strings.Contains(w.Body.String(), "private-") {
				t.Errorf("save was not safely rejected: HTTP %d", w.Code)
			}
			for k, v := range previous {
				if st.GetSetting(k, "") != v {
					t.Errorf("changed %s after failure", k)
				}
			}
			var count int
			if err := st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind='webhook_config'`).Scan(&count); err != nil || count != 0 {
				t.Errorf("unexpected success audit: %d (%v)", count, err)
			}
		})
	}
}

func TestWebhookPrivateSettings(t *testing.T) {
	st := testStoreAPI(t)
	s := &Server{store: st}
	save := func(body string) {
		t.Helper()
		if w := configureWebhook(s, body); w.Code != 200 {
			t.Fatalf("save failed: HTTP %d", w.Code)
		}
	}
	save(`{"url":"https://example.invalid/private-url?key=private-value","secret":"private-key","events":"client,nodes"}`)
	w := httptest.NewRecorder()
	s.webhookStatus(w, httptest.NewRequest("GET", "/api/webhook", nil))
	var d struct {
		Enabled   bool
		SecretSet bool `json:"secret_set"`
		Events    string
	}
	if w.Code != 200 || strings.Contains(w.Body.String(), "private-") || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") || json.Unmarshal(w.Body.Bytes(), &d) != nil || !d.Enabled || !d.SecretSet || d.Events != "client,nodes" {
		t.Error("missing or sensitive status")
	}
	save(`{"secret":"new"}`)
	if st.GetSetting("webhook_events", "") != "client,nodes" || st.GetSetting("webhook_url", "") != "https://example.invalid/private-url?key=private-value" {
		t.Error("lost old filter or address")
	}
	save(`{"events":"node_down"}`)
	if st.GetSetting("webhook_secret", "") != "new" {
		t.Error("lost saved secret")
	}
	for _, body := range []string{`null`, `{}`, `{"events":null}`, `{"url":"file:///private-url"}`, `{"url":"https://private-name:pass@localhost"}`, `{"url":"https://:443"}`, `{"url":"https://example.invalid:65536"}`, `{"url":"https://example.invalid/#private-url"}`, `{"url":"https://example.invalid/ a"}`, `{"url":"http://example.invalid"}`, `{"url":""} {}`} {
		if w := configureWebhook(s, body); w.Code != 400 || strings.Contains(w.Body.String(), "private-") {
			t.Errorf("expected safe validation error, got HTTP %d", w.Code)
		}
	}
	if st.GetSetting("webhook_events", "") != "node_down" || st.GetSetting("webhook_secret", "") != "new" || st.GetSetting("webhook_url", "") != "https://example.invalid/private-url?key=private-value" {
		t.Error("bad request changed settings")
	}
	save(`{"url":"","secret":"","events":""}`)
	for _, k := range []string{"webhook_url", "webhook_secret", "webhook_events"} {
		if st.GetSetting(k, "missing") != "" {
			t.Errorf("%s not cleared", k)
		}
	}
	st.Close()
	w = httptest.NewRecorder()
	s.webhookStatus(w, httptest.NewRequest("GET", "/api/webhook", nil))
	if w.Code < 500 {
		t.Error("read failure shown as disabled")
	}
}

func TestWebhookTestUsesSavedDestination(t *testing.T) {
	st := testStoreAPI(t)
	s := &Server{store: st, webhook: notify.NewWebhook(st)}
	var saved, draft atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { saved.Add(1); w.WriteHeader(204) }))
	defer target.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { draft.Add(1) }))
	defer other.Close()
	if configureWebhook(s, `{"url":"`+target.URL+`","events":"node_down"}`).Code != 200 {
		t.Fatal("loopback not saved")
	}
	check := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.webhookTest(w, httptest.NewRequest("POST", "/api/webhook/test", strings.NewReader(`{"url":"`+other.URL+`"}`)))
		return w
	}
	if w := check(); w.Code != 200 || !strings.Contains(w.Body.String(), `"sent":true`) || saved.Load() != 1 || draft.Load() != 0 {
		t.Error("missing saved delivery or draft sent")
	}
	target.Close()
	if w := check(); w.Code < 400 || strings.Contains(w.Body.String(), target.URL) || strings.Contains(w.Body.String(), `"sent":true`) {
		t.Error("unsafe or false delivery receipt")
	}
}
