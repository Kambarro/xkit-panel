package api

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
)

var r11SettingKeys = []string{"routing_mode", "antifilter_margin", "always_rules", "dns_domestic", "dns_remote"}

func r11Snapshot(t *testing.T, st *store.Store) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, key := range r11SettingKeys {
		var value string
		if err := st.DB().QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&value); err != nil {
			t.Fatal(err)
		}
		out[key] = value
	}
	return out
}
func r11Setup(t *testing.T) (*store.Store, *Server, map[string]string) {
	t.Helper()
	st := testStoreAPI(t)
	if err := st.SetRoutingMode("solo"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAntifilterMargin(false); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAlwaysRules(routing.AlwaysRules{DirectDomains: []string{"old.example"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetDNSSettings(routing.DNSConfig{Domestic: "94.140.14.14", Remote: []string{"1.1.1.1"}}); err != nil {
		t.Fatal(err)
	}
	return st, NewServer(st, nil, "test", "test.local"), r11Snapshot(t, st)
}
func r11Post(s *Server, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.Router().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/routing/mode", strings.NewReader(body)))
	return w
}
func r11AssertUnchanged(t *testing.T, st *store.Store, before map[string]string) {
	t.Helper()
	if got := r11Snapshot(t, st); !reflect.DeepEqual(got, before) {
		t.Errorf("partial routing settings update: before=%v after=%v", before, got)
	}
	events, err := st.RecentEvents(20)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range events {
		if e["kind"] == "routing" && e["severity"] == "ok" {
			t.Error("routing success event emitted for rejected update")
		}
	}
}
func TestR11InvalidDNSDoesNotMutateSettings(t *testing.T) {
	for _, dns := range []string{`{"domestic":"not-an-address","remote":["1.1.1.1"]}`, `{"domestic":"9.9.9.9","remote":["not-an-address"]}`} {
		t.Run(dns, func(t *testing.T) {
			st, s, before := r11Setup(t)
			w := r11Post(s, `{"mode":"ru-direct","margin":true,"always":{"proxy_domains":["new.example"]},"dns":`+dns+`}`)
			if w.Code != 400 {
				t.Errorf("invalid DNS HTTP=%d want400", w.Code)
			}
			r11AssertUnchanged(t, st, before)
		})
	}
}
