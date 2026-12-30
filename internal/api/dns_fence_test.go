package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

func dnsFenceServer(t *testing.T) (*Server, store.ExitDNSProof) {
	t.Helper()
	st := testStoreAPI(t)
	for _, id := range []string{"edge", "other"} {
		if err := st.UpsertNode(store.Node{ID: id, Name: id, Host: id + ".example", Port: 8443, SSHPort: 22, Tunnel: "ws-tls", TunnelCfg: `{}`, Health: "alive", Enabled: true, Expiry: 1}); err != nil {
			t.Fatal(err)
		}
	}
	fp, err := st.ExitDNSFingerprint("edge")
	if err != nil {
		t.Fatal(err)
	}
	return &Server{store: st}, store.ExitDNSProof{Op: strings.Repeat("B", 26), Old: strings.Repeat("1", 64), Candidate: strings.Repeat("2", 64), Target: strings.Repeat("3", 64), Fingerprint: fp}
}

func fencePost(fn http.HandlerFunc, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	fn(w, httptest.NewRequest("POST", "/api/nodes/"+path, strings.NewReader(body)))
	return w
}

func TestDNSFenceRollbackNode(t *testing.T) {
	s, proof := dnsFenceServer(t)
	if _, err := s.store.BeginExitDNS("edge", store.ExitDNSPolicy{}, store.ExitDNSPolicy{}, nil, proof, "good"); err != nil {
		t.Fatal(err)
	}
	if err := s.rollbackNode(RollbackSnapshot{Before: map[string]any{"id": "edge", "enabled": false}}); err != nodesapi.ErrDNSUnconfirmed || !s.getNode("edge").Enabled {
		t.Fatal("rollback crossed an open DNS decision", err)
	}
}

func TestDNSFenceNodeEdits(t *testing.T) {
	s, proof := dnsFenceServer(t)
	d, err := s.store.BeginExitDNS("edge", store.ExitDNSPolicy{}, store.ExitDNSPolicy{}, nil, proof, "good")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, body string
		fn         http.HandlerFunc
	}{
		{"settings", `{"id":"edge","name":"renamed"}`, s.nodeSettings},
		{"toggle", `{"id":"edge","enabled":false}`, s.nodeToggle},
		{"bulk-enable", `{"ids":["other","edge"],"enabled":false}`, s.bulkEnableNodes},
	} {
		if w := fencePost(tc.fn, tc.path, tc.body); w.Code != 409 || !strings.Contains(w.Body.String(), "DNS") {
			t.Errorf("%s: expected DNS conflict, got %d", tc.path, w.Code)
		}
	}
	if !s.getNode("other").Enabled {
		t.Error("partial bulk change")
	}
	if fp, e := s.store.ExitDNSFingerprint("edge"); e != nil || fp != proof.Fingerprint {
		t.Fatal("identity changed", e)
	}
	if w := fencePost(s.nodeSettings, "settings", `{"id":"other","name":"renamed"}`); w.Code != 200 {
		t.Fatal("unrelated node blocked")
	}
	if err = s.store.ResolveExitDNS(d, "", false); err != nil {
		t.Fatal(err)
	}
	if w := fencePost(s.nodeSettings, "settings", `{"id":"edge","name":"renamed"}`); w.Code != 200 || s.getNode("edge").Name != "renamed" {
		t.Fatal("rename still blocked")
	}
}

func TestDNSFenceRenameRechecksAtWrite(t *testing.T) {
	s, proof := dnsFenceServer(t)
	// Country allocation runs after preflight but before the settings UPDATE.
	if _, err := s.store.DB().Exec(`CREATE TRIGGER dns_arrives AFTER INSERT ON country_codes BEGIN
		INSERT INTO settings(key,value) VALUES ('exit_dns_decision_v1:edge','unreadable'); END`); err != nil {
		t.Fatal(err)
	}
	w := fencePost(s.nodeSettings, "settings", `{"id":"edge","name":"renamed","country":"ZZ"}`)
	if w.Code != 409 || s.getNode("edge").Country != "" {
		t.Fatalf("late decision did not fence the entire settings update: %d", w.Code)
	}
	if fp, err := s.store.ExitDNSFingerprint("edge"); err != nil || fp != proof.Fingerprint {
		t.Fatal("late decision lost its identity", err)
	}
}

func TestDNSFenceConcurrentRename(t *testing.T) {
	s, proof := dnsFenceServer(t)
	for range 12 {
		start := make(chan struct{})
		done := make(chan int, 1)
		go func() {
			<-start
			done <- fencePost(s.nodeSettings, "settings", `{"id":"edge","name":"renamed"}`).Code
		}()
		close(start)
		d, err := s.store.BeginExitDNS("edge", store.ExitDNSPolicy{}, store.ExitDNSPolicy{}, nil, proof, "good")
		code := <-done
		if err == nil {
			if code != 409 || s.store.ResolveExitDNS(d, "", false) != nil {
				t.Fatalf("DNS intent won but rename returned %d or recovery failed", code)
			}
		} else {
			if err != store.ErrExitDNSConflict || code != 200 || s.getNode("edge").Name != "renamed" {
				t.Fatalf("expected rename to invalidate old DNS preview: %d %v", code, err)
			}
			if w := fencePost(s.nodeSettings, "settings", `{"id":"edge","name":"edge"}`); w.Code != 200 {
				t.Fatal("restore name", w.Code)
			}
		}
	}
}

func TestDNSFenceRoutes(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	previous := masterConfigPath
	masterConfigPath = t.TempDir() + "/config.json"
	t.Cleanup(func() { masterConfigPath = previous })
	s, _ := dnsFenceServer(t)
	if err := s.store.SetSetting("exit_dns_decision_v1:edge", "broken"); err != nil {
		t.Fatal(err)
	}
	sentinel := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }
	guard := s.guardNodePath(sentinel)
	for _, tc := range []struct {
		path, body string
		fn         http.HandlerFunc
		want       int
	}{
		{"transport", `{"id":"edge"}`, guard, 409},
		{"retunnel", `{"id":"edge"}`, guard, 409},
		{"tunnel/update", `{"id":"edge"}`, guard, 409},
		{"migrate-ssh", `{"id":"edge"}`, guard, 409},
		{"migrate-site", `{"id":"edge"}`, s.guardPathChange(sentinel, true), 409},
		{"awg-cascade", `{"id":"edge"}`, guard, 409},
		{"delete?id=edge", `{"id":"other"}`, guard, 409},
		{"bulk-delete", `{"ids":["edge","other"]}`, guard, 409},
		{"delete-expired", `{"ids":["other"]}`, s.guardNodePath(s.deleteExpiredNodes), 409},
		{"repair-ufw", `{"id":"edge"}`, guard, 204},
		{"transport", `{"id":"other"}`, guard, 204},
	} {
		if w := fencePost(tc.fn, tc.path, tc.body); w.Code != tc.want {
			t.Errorf("%s: got %d want %d", tc.path, w.Code, tc.want)
		}
	}
	if s.getNode("edge") == nil || s.getNode("other") == nil {
		t.Fatal("expired nodes removed")
	}
	if s.pathChangeBlock("edge", false) == "" {
		t.Error("bot bypass")
	}
	if err := s.nodesAPI().CheckTransportChange("edge"); err != nil {
		t.Fatal("DNS reconciliation readiness check blocked", err)
	}
}

func TestDNSFenceAWG(t *testing.T) {
	st := testStoreAPI(t)
	s, _ := setupAWGTransportFixture(t, st)
	if err := st.SetSetting("exit_dns_decision_v1:"+awgRegressionNode, "invalid"); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"start", "stop"} {
		if w := fencePost(s.awgCascadeHandler, "awg-cascade", `{"id":"`+awgRegressionNode+`","action":"`+action+`"}`); w.Code != 409 || !strings.Contains(w.Body.String(), "DNS") {
			t.Errorf("%s: %d", action, w.Code)
		}
	}
	if len(st.EnabledAWGCascades()) != 1 {
		t.Error("AWG changed")
	}
}

func TestDNSFencePath(t *testing.T) {
	s, _ := dnsFenceServer(t)
	if err := s.store.SetSetting("exit_dns_decision_v1:edge", "broken"); err != nil {
		t.Fatal(err)
	}
	s.pathOps = &pathOperations{discover: func(context.Context, string, string) nodesapi.NodePaths { return nodesapi.NodePaths{} }}
	w := httptest.NewRecorder()
	s.nodePath(w, httptest.NewRequest("GET", "/api/nodes/path?id=edge", nil))
	if w.Code != 200 {
		t.Fatal("path diagnostics blocked")
	}
	if w := fencePost(s.nodePath, "path", `{"id":"edge","mode":"auto"}`); w.Code != 409 || !strings.Contains(w.Body.String(), "DNS") {
		t.Errorf("path: expected DNS conflict, got %d", w.Code)
	}
}
