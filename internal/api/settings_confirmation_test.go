package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSettingsReadFailureIsNotOff(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "test.local")
	get := func() int {
		w := httptest.NewRecorder()
		srv.getSettings(w, httptest.NewRequest(http.MethodGet, "/api/settings?key=expert_mode", nil))
		return w.Code
	}
	if get() != http.StatusOK {
		t.Fatal("missing preference must use the default")
	}
	if err := st.DB().Close(); err != nil {
		t.Fatal(err)
	}
	if code := get(); code != http.StatusServiceUnavailable {
		t.Fatalf("database failure reported as %d", code)
	}
}

func TestSettingsWriteRefused(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "test.local")
	if _, err := st.DB().Exec("PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	srv.setSettings(w, httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(`{"key":"expert_mode","value":"1"}`)))
	if w.Code != http.StatusInternalServerError || st.GetSetting("expert_mode", "") != "" {
		t.Fatalf("refused setting reported as %d", w.Code)
	}
}
