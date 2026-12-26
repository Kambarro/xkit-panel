package clientsapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestPublicCountryRollbackKeepsLaterAdminChoice(t *testing.T) {
	s, err := store.Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const email = "client@example.org"
	if err := s.UpsertClient(store.Client{Email: email, UUID: "u", SubID: "sub", Enabled: true, Country: "NL", CountryCode: 5}); err != nil {
		t.Fatal(err)
	}
	ctrl := balancer.NewController(s, nil) // No nodes: assignment fails without network access.
	api := NewDeps(Deps{Store: s, Ctrl: func() *balancer.Controller { return ctrl }})
	admin := false
	s.EventHook = func(kind, severity, _, _ string) {
		if kind == "country_change" && severity == "error" && !admin {
			admin = true
			if _, err := s.ChangeClientCountry(email, "any", 0, "admin"); err != nil {
				t.Fatal(err)
			}
		}
	}
	w := httptest.NewRecorder()
	api.PublicClientCountry(w, httptest.NewRequest(http.MethodPost, "/sub/country", strings.NewReader(`{"country":"any"}`)), "sub")
	var response struct {
		OK, Degraded bool
		Country      string
		Error        string
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(response.Error, store.ErrCountryUnavailable.Error()) {
		t.Fatal("conflicting choice reported as missing country:", response.Error)
	}
	cl, err := s.GetClient(email)
	if !admin || err != nil || cl == nil || cl.Country != "any" || cl.CountryCode != 0 || response.OK || !response.Degraded || response.Country != "any" {
		t.Fatalf("admin=%t client=%+v err=%v response=%s", admin, cl, err, w.Body)
	}
}
