package api

import (
	"crypto/sha256"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDNSPolicyDriftConsent(t *testing.T) {
	// The worker has read B from the selected node, but the restored DB still says A.
	s, owner := newAPITestServer(t)
	if err := s.store.UpsertNode(store.Node{ID: "a", Name: "One", Host: "first.invalid", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	before, err := s.store.ExitDNSPolicy()
	if err != nil {
		t.Fatal(err)
	}
	identity, err := s.dnsIdentity(t.Context(), "a")
	if err != nil {
		t.Fatal(err)
	}
	p := dnsPolicyPlan{scope: "node", id: "a", before: before, identity: identity, expires: time.Now().Add(time.Minute), previous: []string{"9.9.9.9"}, stamp: "verified-in-fixture", token: "fixture"}
	if p.compareDisk() != "" || !p.drift || !s.currentDNSPlan(t.Context(), &p) {
		t.Fatal("cannot preview proven drift after DB restore")
	}
	for _, kind := range []string{"master", "awg", "node"} {
		untrusted := p
		untrusted.scope = kind
		untrusted.drift = false
		if kind == "node" {
			untrusted.stamp = ""
		}
		if untrusted.compareDisk() != "changed" || untrusted.drift {
			t.Fatal("unconfirmed drift", kind)
		}
	}
	req := migrationRequest(`{"action":"apply","token":"fixture","confirm":true}`)
	req.URL.Path = "/api/server/dns/policy"
	owner(req)
	cookie, err := req.Cookie("xkit_session")
	if err != nil {
		t.Fatal(err)
	}
	p.owner = sha256.Sum256([]byte(cookie.Value))
	s.dnsPlans.preview = &p
	rec := httptest.NewRecorder()
	s.Router().ServeHTTP(rec, req)
	if rec.Code != 409 || s.dnsPlans.preview != &p || s.dnsPlans.last.State != "" {
		t.Fatal("applied drift without distinct consent")
	}
	if previous, err := s.store.EffectiveExitDNS("a"); err != nil || !slices.Equal(previous, p.receipt) {
		t.Fatal("changed SQLite before owner vote")
	}
	if _, err = s.store.DB().Exec(`UPDATE nodes SET host='changed.invalid' WHERE id='a'`); err != nil {
		t.Fatal(err)
	}
	if s.currentDNSPlan(t.Context(), &p) {
		t.Fatal("changed node accepted")
	}
}
