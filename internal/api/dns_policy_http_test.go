package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDNSPolicyTemplateLifecycle(t *testing.T) {
	isolateRestoreLock(t)
	s, owner := newAPITestServer(t)
	if err := s.store.UpsertNode(store.Node{ID: "id", Name: "One", Host: "first.invalid", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	type response struct {
		Token, State, Scope, ID string
		Proposed                []string
		Restart                 bool
	}
	call := func(body string, want int) response {
		t.Helper()
		r := migrationRequest(body)
		r.URL.Path = "/api/server/dns/policy"
		owner(r)
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		var res response
		if w.Code != want || json.Unmarshal(w.Body.Bytes(), &res) != nil {
			t.Fatalf("status %d want %d", w.Code, want)
		}
		return res
	}
	for _, bad := range []string{`{"action":"status","token":""}`, `{"action":"preview","scope":"common","servers":["127.0.0.1"]}`, `{"action":"preview","scope":"master","inherit":true}`, `{"action":"preview","scope":"node","id":"id","servers":["tls://dns.google"]}`, `{"action":"preview","scope":"node","id":"id","inherit":true,"servers":["8.8.8.8"]}`, `{"action":"status","action":"preview"}`, `{"action":"apply","confirm":true}`, `{"action":"preview","scope":"common","servers":null}`} {
		call(bad, 400)
	}
	preview := `{"action":"preview","scope":"common","id":"","servers":["9.9.9.9","1.1.1.1"],"inherit":false}`
	call(`{"action":"preview","scope":"common","id":"","servers":["2606:4700:4700:0:0:0:0:1111"],"inherit":false}`, 400)
	plan := call(preview, 200)
	if plan.State != "preview" || plan.Token == "" || plan.Restart || len(plan.Proposed) != 2 {
		t.Fatal("wrong preview")
	}
	policy, err := s.store.ExitDNSPolicy()
	if err != nil || len(policy.Common) != 0 {
		t.Fatal("preview wrote settings")
	}
	apply := `{"action":"apply","token":"` + plan.Token + `","confirm":true}`
	wait := func(token string) response {
		t.Helper()
		until := time.Now().Add(4 * time.Second)
		for time.Now().Before(until) {
			res := call(`{"action":"result","token":"`+token+`"}`, 200)
			if res.State != "running" {
				return res
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("operation stuck")
		return response{}
	}
	call(`{"action":"apply","token":"`+plan.Token+`","confirm":false}`, 400)
	call(`{"action":"apply","token":"`+plan.Token+`","confirm":true,"accept_drift":true}`, 409)
	if res := call(apply, 202); res.Token != plan.Token || res.State != "running" {
		t.Fatal("missing receipt")
	}
	if res := wait(plan.Token); res.State != "applied" || res.Scope != "common" {
		t.Fatal(res.State)
	}
	call(apply, 409)
	policy, err = s.store.ExitDNSPolicy()
	if err != nil || len(policy.Common) != 2 || policy.Common[0] != "9.9.9.9" {
		t.Fatal("not saved")
	}
	if ips, err := s.store.EffectiveExitDNS("id"); err != nil || len(ips) != 0 {
		t.Fatal("template changed node")
	}
	if len(s.store.DNSSettings().Remote) == 0 {
		t.Fatal("subscription DNS")
	}
	stale := call(`{"action":"preview","scope":"common","id":"","servers":[],"inherit":false}`, 200)
	other := policy
	other.Common = []string{"8.8.8.8"}
	if err := s.store.SaveExitDNSPolicy(policy, other); err != nil {
		t.Fatal(err)
	}
	call(`{"action":"apply","token":"`+stale.Token+`","confirm":true}`, 409)
	if saved, err := s.store.ExitDNSPolicy(); err != nil || len(saved.Common) != 1 || saved.Common[0] != "8.8.8.8" {
		t.Fatal("stale preview overwrote concurrent change")
	}
}
