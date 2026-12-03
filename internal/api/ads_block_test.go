package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestClientAdsBlockAPI(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertClient(store.Client{Email: "client@example.com", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(st, nil, "test", "vpn.example.com").Router()
	req := httptest.NewRequest(http.MethodPost, "/api/clients/ads-block", bytes.NewBufferString(`{"email":"client@example.com","level":2}`))
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := st.AdsBlock("client@example.com"); got != 2 {
		t.Fatalf("stored level=%d", got)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/clients/ads-block", bytes.NewBufferString(`{"email":"client@example.com","level":3}`))
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid status=%d", rec.Code)
	}
	if got := st.AdsBlock("client@example.com"); got != 2 {
		t.Fatalf("invalid changed level=%d", got)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/clients", nil)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var clients []struct {
		AdsBlock int `json:"ads_block"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&clients); err != nil {
		t.Fatal(err)
	}
	if len(clients) != 1 || clients[0].AdsBlock != 2 {
		t.Fatalf("clients response=%#v", clients)
	}
}
