package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// TestPublicAdsBlockWrapper — тонкая обёртка Server.PublicClientAdsBlock
// пробрасывает в clientsapi: GET отдаёт уровень, POST (application/json)
// атомарно меняет; disabled/unknown subId → 404; no-store заголовок.
func TestPublicAdsBlockWrapper(t *testing.T) {
	s := testStoreAPI(t)
	if err := s.UpsertClient(store.Client{
		Email: "wrap@xkit.local", UUID: "11111111-1111-4111-8111-111111111111",
		SubID: "subwrap", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(s, nil, "test", "vpn.example.com")

	// GET → level 0 + no-store.
	w := httptest.NewRecorder()
	srv.PublicClientAdsBlock(w, httptest.NewRequest(http.MethodGet, "/x/subwrap/ads-block", nil), "subwrap")
	if w.Code != 200 {
		t.Fatalf("GET: %d %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control=%q want no-store", got)
	}
	var get struct {
		Level int `json:"level"`
	}
	json.Unmarshal(w.Body.Bytes(), &get)
	if get.Level != 0 {
		t.Fatalf("GET level=%d want 0", get.Level)
	}

	// POST 0→1 (application/json) → ok, stored.
	req := httptest.NewRequest(http.MethodPost, "/x/subwrap/ads-block", strings.NewReader(`{"level":1}`))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	srv.PublicClientAdsBlock(w, req, "subwrap")
	if w.Code != 200 {
		t.Fatalf("POST 0→1: %d %s", w.Code, w.Body.String())
	}
	if got := s.AdsBlock("wrap@xkit.local"); got != 1 {
		t.Fatalf("stored level=%d want 1", got)
	}

	// unknown subId → 404.
	w = httptest.NewRecorder()
	srv.PublicClientAdsBlock(w, httptest.NewRequest(http.MethodGet, "/x/zzz/ads-block", nil), "deadbeefdeadbeef")
	if w.Code != 404 {
		t.Fatalf("unknown subId: %d want 404", w.Code)
	}
}
