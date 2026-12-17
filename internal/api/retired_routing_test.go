package api

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestRetiredPersonalRouting(t *testing.T) {
	st := testStoreAPI(t)
	const email = "legacy@example.invalid"
	const legacy = `{"proxy_sites":["domain:legacy.invalid"]}`
	if err := st.UpsertClient(store.Client{Email: email, UUID: "u1", SubID: "s1", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE clients SET routing_mode='custom',allow_custom_routing=1,custom_rules=?,ads_block=2 WHERE email=?`, legacy, email); err != nil {
		t.Fatal(err)
	}
	s := NewServer(st, nil, "test", "example.invalid")
	router := s.Router()
	for _, path := range []string{"/api/clients/routing", "/api/clients/routing/allow", "/s1/routing"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", path, strings.NewReader(`{"email":"legacy@example.invalid","mode":"default","allow":false}`))
		if path == "/s1/routing" {
			s.PublicClientRouting(w, r, "s1")
		} else {
			router.ServeHTTP(w, r)
		}
		if w.Code != 410 {
			t.Errorf("%s: %d want 410", path, w.Code)
		}
	}
	var mode, raw string
	var allow, ads int
	if err := st.DB().QueryRow(`SELECT routing_mode,custom_rules,allow_custom_routing,ads_block FROM clients WHERE email=?`, email).Scan(&mode, &raw, &allow, &ads); err != nil || mode != "custom" || raw != legacy || allow != 1 || ads != 2 {
		t.Fatalf("legacy fields or ad preference changed: %v", err)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest("GET", "/api/clients/routing?email="+email, nil))
	if w.Code != 200 || strings.Contains(w.Body.String(), "legacy.invalid") || !strings.Contains(w.Body.String(), `"allowed":false`) {
		t.Fatal("legacy rules exposed by routing preview")
	}
}
