package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNodePassportRoute(t *testing.T) {
	srv := NewServer(testStoreAPI(t), nil, "test", "vpn.example.com")
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/passport", strings.NewReader(`{"id":"node-1","kind":"invalid"}`))
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/nodes/passport: code=%d body=%s", rec.Code, rec.Body.String())
	}
}
