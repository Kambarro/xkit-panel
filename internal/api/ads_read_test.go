package api

import (
	"github.com/kambarro/xkit-panel/internal/store"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdsBlockMissingOrBroken(t *testing.T) {
	st := testStoreAPI(t)
	const email = "ads@test"
	if err := st.UpsertClient(store.Client{Email: email, Enabled: true, SubID: "ads1"}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(st, nil, "test", "example.invalid")
	h := srv.Router()
	for _, body := range []string{`{"email":"ads@test"}`, `{"email":"ads@test","level":null}`} {
		if err := st.SetAdsBlock(email, 2); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/api/clients/ads-block", strings.NewReader(body)))
		if w.Code != 400 || st.AdsBlock(email) != 2 {
			t.Errorf("missing level changed filter: %d", w.Code)
		}
	}
	if _, err := st.DB().Exec(`ALTER TABLE clients RENAME COLUMN ads_block TO broken_filter`); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/clients/ads-block", "/api/clients/routing", "/api/clients/routing/deeplink", "/sub/ads1/ads-block"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", path+"?email="+email, nil)
		if strings.HasPrefix(path, "/sub/") {
			srv.PublicClientAdsBlock(w, req, "ads1")
		} else {
			h.ServeHTTP(w, req)
		}
		if w.Code != 503 || strings.Contains(w.Body.String(), "ads_block") {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
}
