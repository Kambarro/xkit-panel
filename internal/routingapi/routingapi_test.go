package routingapi

// Тесты домена после выноса из internal/api (этап 1.4).

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func newStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestCountriesReference(t *testing.T) {
	w := httptest.NewRecorder()
	New(nil).Countries(w, httptest.NewRequest(http.MethodGet, "/api/countries/reference", nil))
	if w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	var got []struct {
		Code string `json:"code"`
		RU   string `json:"ru"`
		EN   string `json:"en"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("json: %v", err)
	}
	if len(got) < 50 {
		t.Fatalf("справочник подозрительно мал: %d", len(got))
	}
	found := false
	for _, c := range got {
		if c.Code == "NL" && c.RU != "" && c.EN != "" {
			found = true
		}
		if c.Code == "" || c.RU == "" || c.EN == "" {
			t.Fatalf("неполная запись: %+v", c)
		}
	}
	if !found {
		t.Fatal("NL отсутствует в справочнике")
	}
}

func TestDefaultRoutingGetPostReset(t *testing.T) {
	st := newStore(t)
	api := New(st)

	// GET — встроенный дефолт (непустой)
	w := httptest.NewRecorder()
	api.DefaultRouting(w, httptest.NewRequest(http.MethodGet, "/api/routing/default", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "direct_sites") {
		t.Fatalf("GET: status=%d body=%s", w.Code, w.Body.String())
	}

	// POST — нормализация: пустые токены отбрасываются (A-29)
	body := `{"direct_sites":["geosite:private","","  "],"proxy_sites":["geosite:youtube"],"block_sites":[],"direct_ip":[],"proxy_ip":[],"block_ip":[]}`
	w = httptest.NewRecorder()
	api.DefaultRouting(w, httptest.NewRequest(http.MethodPost, "/api/routing/default", strings.NewReader(body)))
	if w.Code != 200 {
		t.Fatalf("POST: status=%d body=%s", w.Code, w.Body.String())
	}
	saved := st.DefaultRouting()
	if len(saved.DirectSites) != 1 || saved.DirectSites[0] != "geosite:private" {
		t.Fatalf("нормализация не сработала: %#v", saved.DirectSites)
	}

	// RESET — возвращает встроенный набор
	w = httptest.NewRecorder()
	api.ResetDefaultRouting(w, httptest.NewRequest(http.MethodPost, "/api/routing/default/reset", nil))
	if w.Code != 200 {
		t.Fatalf("reset: status=%d", w.Code)
	}
	if got := st.DefaultRouting(); len(got.ProxySites) == 0 {
		t.Fatalf("после reset дефолт пуст: %#v", got)
	}
}