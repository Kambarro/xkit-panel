package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestManagedAWGEnableRejectsUnsupportedModeWithoutChangingSavedState(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "example.invalid")
	before, err := st.GetAWGServer()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		body string
		code int
	}{
		{"legacy version", `{"enabled":true,"version":"2.0","managed":true}`, http.StatusBadRequest},
		{"no Xray", `{"enabled":true,"version":"3.1","managed":true}`, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/amnezia/enable", strings.NewReader(tc.body))
			w := httptest.NewRecorder()
			srv.awgEnable(w, r)
			if w.Code != tc.code {
				t.Fatalf("got HTTP %d: %s, want %d", w.Code, w.Body, tc.code)
			}
			after, err := st.GetAWGServer()
			if err != nil || *after != *before || srv.awgMu.srv != nil {
				t.Fatalf("rejected activation changed persist/runtime: err=%v", err)
			}
		})
	}
}
