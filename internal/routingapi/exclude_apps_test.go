package routingapi

// Тесты HTTP-хендлеров списка exclude-apps.
// Контракт: GET/POST ExcludeApps (bounded 64KiB, DisallowUnknownFields,
// no trailing JSON, обязательные enabled+extra_packages); POST ResetExcludeApps;
// методы 405; invalid 400; oversize 413; storage 500; success 200 flat-view.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/appexclude"
)

func TestExcludeAppsGETDefault(t *testing.T) {
	api := New(newStore(t))
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodGet, "/api/routing/exclude-apps", nil))
	if w.Code != 200 {
		t.Fatalf("GET status=%d body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control: хотим no-store, got %q", got)
	}
	var v excludeAppsView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("json: %v body=%s", err, w.Body.String())
	}
	if v.Enabled {
		t.Fatal("default GET должен быть Enabled=false (opt-in)")
	}
	if len(v.BuiltinPackages) != 30 {
		t.Fatalf("builtin_packages: хотим 30, got %d", len(v.BuiltinPackages))
	}
	if len(v.Packages) != 30 {
		t.Fatalf("packages (builtin) должен быть 30, got %d", len(v.Packages))
	}
	if v.MaxCSVBytes != 2048 {
		t.Fatalf("max_csv_bytes: хотим 2048, got %d", v.MaxCSVBytes)
	}
	if v.HappProviderID != "" {
		t.Fatalf("default happ_provider_id должен быть пуст, got %q", v.HappProviderID)
	}
	if strings.Contains(w.Body.String(), `"extra_packages":null`) {
		t.Fatal("extra_packages не должен быть null")
	}
}

func TestExcludeAppsPOSTValid(t *testing.T) {
	api := New(newStore(t))
	body := `{"enabled":true,"extra_packages":["ru.z.app","com.a.app"]}`
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(body)))
	if w.Code != 200 {
		t.Fatalf("POST valid status=%d body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control: хотим no-store, got %q", got)
	}
	var v excludeAppsView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("json: %v body=%s", err, w.Body.String())
	}
	if !v.Enabled || len(v.ExtraPackages) != 2 || len(v.Packages) != 32 {
		t.Fatalf("неожиданный view: %#v body=%s", v, w.Body.String())
	}
	// persisted — повторный GET возвращает то же
	w2 := httptest.NewRecorder()
	api.ExcludeApps(w2, httptest.NewRequest(http.MethodGet, "/api/routing/exclude-apps", nil))
	if w2.Code != 200 {
		t.Fatalf("GET после POST status=%d", w2.Code)
	}
	if !strings.Contains(w2.Body.String(), "ru.z.app") {
		t.Fatalf("POST не сохранился: %s", w2.Body.String())
	}
}

func TestExcludeAppsPOSTHappProviderID(t *testing.T) {
	api := New(newStore(t))
	body := `{"enabled":true,"extra_packages":[],"happ_provider_id":"prov-123_X"}`
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(body)))
	if w.Code != 200 {
		t.Fatalf("POST happ status=%d body=%s", w.Code, w.Body.String())
	}
	var v excludeAppsView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("json: %v", err)
	}
	if v.HappProviderID != "prov-123_X" {
		t.Fatalf("happ_provider_id не отражён: %q", v.HappProviderID)
	}
	w2 := httptest.NewRecorder()
	api.ExcludeApps(w2, httptest.NewRequest(http.MethodGet, "/api/routing/exclude-apps", nil))
	if !strings.Contains(w2.Body.String(), `"happ_provider_id":"prov-123_X"`) {
		t.Fatalf("happ_provider_id не сохранён: %s", w2.Body.String())
	}
}

func TestExcludeAppsPOSTInvalidJSON(t *testing.T) {
	api := New(newStore(t))
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader("{bad json")))
	if w.Code != 400 {
		t.Fatalf("bad json status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestExcludeAppsPOSTUnknownFieldRejected(t *testing.T) {
	api := New(newStore(t))
	body := `{"enabled":true,"extra_packages":[],"evil":"x"}`
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(body)))
	if w.Code != 400 {
		t.Fatalf("unknown field status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestExcludeAppsPOSTTrailingJSONRejected(t *testing.T) {
	api := New(newStore(t))
	body := `{"enabled":true,"extra_packages":[]}{"enabled":false,"extra_packages":[]}`
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(body)))
	if w.Code != 400 {
		t.Fatalf("trailing JSON status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestExcludeAppsPOSTMissingEnabled(t *testing.T) {
	api := New(newStore(t))
	body := `{"extra_packages":[]}`
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(body)))
	if w.Code != 400 {
		t.Fatalf("missing enabled status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestExcludeAppsPOSTEnabledWrongType(t *testing.T) {
	api := New(newStore(t))
	body := `{"enabled":"true","extra_packages":[]}`
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(body)))
	if w.Code != 400 {
		t.Fatalf("enabled wrong type status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestExcludeAppsPOSTMissingExtraPackages(t *testing.T) {
	api := New(newStore(t))
	body := `{"enabled":true}`
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(body)))
	if w.Code != 400 {
		t.Fatalf("missing extra_packages status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestExcludeAppsPOSTExtraPackagesWrongType(t *testing.T) {
	api := New(newStore(t))
	body := `{"enabled":true,"extra_packages":"notarray"}`
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(body)))
	if w.Code != 400 {
		t.Fatalf("extra_packages wrong type status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestExcludeAppsPOSTExtraPackagesNullRejected(t *testing.T) {
	api := New(newStore(t))
	body := `{"enabled":true,"extra_packages":null}`
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(body)))
	if w.Code != 400 {
		t.Fatalf("extra_packages null status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestExcludeAppsPOSTOversize413(t *testing.T) {
	api := New(newStore(t))
	big := `{"enabled":true,"extra_packages":["` + strings.Repeat("a.b", 25000) + `"]}`
	if len(big) <= 64*1024 {
		t.Fatalf("тестовое тело слишком маленькое: %d", len(big))
	}
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(big)))
	if w.Code != 413 {
		t.Fatalf("oversize status=%d body=%s (хотим 413)", w.Code, w.Body.String())
	}
}

func TestExcludeAppsPOSTInvalidPackage400(t *testing.T) {
	api := New(newStore(t))
	body := `{"enabled":true,"extra_packages":["<script>","com.evil\r\nX"]}`
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(body)))
	if w.Code != 400 {
		t.Fatalf("invalid package status=%d body=%s (хотим 400)", w.Code, w.Body.String())
	}
}

func TestExcludeAppsPOSTOverbudget400(t *testing.T) {
	api := New(newStore(t))
	long := "a0." + strings.Repeat("b", 208)
	parts := []string{`"` + long + `"`}
	for i := 1; i < 12; i++ {
		parts = append(parts, `"a`+strconv.Itoa(i)+`.`+strings.Repeat("b", 208)+`"`)
	}
	body := `{"enabled":true,"extra_packages":[` + strings.Join(parts, ",") + `]}`
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(body)))
	if w.Code != 400 {
		t.Fatalf("overbudget status=%d body=%s (хотим 400)", w.Code, w.Body.String())
	}
}

func TestExcludeAppsPOSTStorage500(t *testing.T) {
	st := newStore(t)
	st.Close() // имитируем сбой хранилища
	api := New(st)
	body := `{"enabled":true,"extra_packages":[]}`
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(body)))
	if w.Code != 500 {
		t.Fatalf("storage fail status=%d body=%s (хотим 500)", w.Code, w.Body.String())
	}
	// generic 500 без SQL/path деталей
	if strings.Contains(w.Body.String(), "sql:") || strings.Contains(w.Body.String(), "database") {
		t.Fatalf("500 тело утекает детали хранилища: %s", w.Body.String())
	}
}

func TestExcludeAppsPOSTHappProviderIDInvalid400(t *testing.T) {
	api := New(newStore(t))
	body := `{"enabled":true,"extra_packages":[],"happ_provider_id":"has space"}`
	w := httptest.NewRecorder()
	api.ExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps", strings.NewReader(body)))
	if w.Code != 400 {
		t.Fatalf("invalid happ_provider_id status=%d body=%s (хотим 400)", w.Code, w.Body.String())
	}
}

func TestExcludeAppsMethodNotAllowed(t *testing.T) {
	api := New(newStore(t))
	for _, m := range []string{http.MethodPut, http.MethodDelete, http.MethodPatch} {
		w := httptest.NewRecorder()
		api.ExcludeApps(w, httptest.NewRequest(m, "/api/routing/exclude-apps", nil))
		if w.Code != 405 {
			t.Fatalf("%s status=%d (хотим 405)", m, w.Code)
		}
	}
}

func TestResetExcludeApps(t *testing.T) {
	st := newStore(t)
	api := New(st)
	if err := st.SetExcludeApps(appexclude.Config{Enabled: true, ExtraPackages: []string{"ru.x.app"}}); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	api.ResetExcludeApps(w, httptest.NewRequest(http.MethodPost, "/api/routing/exclude-apps/reset", nil))
	if w.Code != 200 {
		t.Fatalf("reset status=%d body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control: хотим no-store, got %q", got)
	}
	var v excludeAppsView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("json: %v body=%s", err, w.Body.String())
	}
	if v.Enabled {
		t.Fatal("после reset Enabled должен быть false (Default)")
	}
	if len(v.ExtraPackages) != 0 {
		t.Fatalf("после reset extras должны быть пусты, got %v", v.ExtraPackages)
	}
	w2 := httptest.NewRecorder()
	api.ExcludeApps(w2, httptest.NewRequest(http.MethodGet, "/api/routing/exclude-apps", nil))
	var v2 excludeAppsView
	if err := json.Unmarshal(w2.Body.Bytes(), &v2); err != nil {
		t.Fatalf("json: %v", err)
	}
	if v2.Enabled || len(v2.ExtraPackages) != 0 {
		t.Fatalf("GET после reset не Default: %#v", v2)
	}
}

func TestResetExcludeAppsMethodNotAllowed(t *testing.T) {
	api := New(newStore(t))
	w := httptest.NewRecorder()
	api.ResetExcludeApps(w, httptest.NewRequest(http.MethodGet, "/api/routing/exclude-apps/reset", nil))
	if w.Code != 405 {
		t.Fatalf("reset GET status=%d (хотим 405)", w.Code)
	}
}

// excludeAppsView берётся из impl (exclude_apps.go) — пакет общий.
