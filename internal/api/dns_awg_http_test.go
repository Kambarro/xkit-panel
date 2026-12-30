package api

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Exercise a real userspace tunnel and SQLite across the HTTP boundary.
func TestDNSPolicyAWGHTTP(t *testing.T) {
	isolateRestoreLock(t)
	s, owner := newAPITestServer(t)
	_, c, stack := dnsCascade(t)
	id := c.nodeID
	if err := s.store.UpsertNode(store.Node{ID: id, Host: "127.0.0.1", Enabled: true, Health: "alive"}); err != nil {
		t.Fatal(err)
	}
	if err := s.store.UpsertAWGCascade(store.AWGCascade{NodeID: id, Port: c.nodePort, NodePub: c.nodePub, MasterPub: c.masterPub, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	serveCascadeDNS(t, stack, "1.1.1.1", cascadeAnswer)
	type reply struct {
		State, Scope, ID, Token string
		Restart                 bool
		Nodes                   []struct{ Applied, Override []string }
		Checks                  []any
	}
	post := func(path, body string, want int) reply {
		t.Helper()
		r := migrationRequest(body)
		r.URL.Path = "/api/server/dns/" + path
		owner(r)
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		var res reply
		if w.Code != want || json.Unmarshal(w.Body.Bytes(), &res) != nil {
			t.Fatalf("%s: %d want %d", path, w.Code, want)
		}
		return res
	}
	test := post("node", `{"id":"`+id+`","scope":"awg"}`, 200)
	if test.ID != id || test.Scope != "awg" || len(test.Checks) != 4 {
		t.Fatal("wrong AWG measurement")
	}
	plan := post("policy", `{"action":"preview","scope":"awg","id":"`+id+`","inherit":false,"servers":["1.1.1.1"]}`, 200)
	if plan.Restart || plan.Token == "" {
		t.Fatal("unexpected restart or no receipt")
	}
	post("policy", `{"action":"apply","token":"`+plan.Token+`","confirm":true}`, 202)
	until := time.Now().Add(10 * time.Second)
	for {
		res := post("policy", `{"action":"result","token":"`+plan.Token+`"}`, 200)
		if res.State == "applied" {
			break
		}
		if res.State != "running" || time.Now().After(until) {
			t.Fatal(res.State)
		}
		time.Sleep(10 * time.Millisecond)
	}
	saved := post("policy", `{"action":"status"}`, 200)
	if len(saved.Nodes) != 1 || !slices.Equal(saved.Nodes[0].Override, []string{"1.1.1.1"}) || !slices.Equal(saved.Nodes[0].Applied, saved.Nodes[0].Override) {
		t.Fatal("missing AWG receipt")
	}
	if current, err := s.store.EffectiveExitDNS(id); err != nil || len(current) != 0 {
		t.Fatal("Xray settings changed")
	}
}
