package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestSiteMigrationPermissions(t *testing.T) {
	s, admin := newAPITestServer(t)
	if err := s.store.UpsertNode(store.Node{ID: "ssh-test", Name: "Fixture", Host: "site.example.org", Port: 443, SSHPort: 22, Tunnel: "hysteria2", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name string
		want int
	}{{"anonymous", 401}, {"foreign", 403}, {"key", 403}, {"unconfirmed", 400}, {"wrong-transport", 409}} {
		body := migrationBody
		if x.name == "unconfirmed" {
			body = strings.Replace(body, "true", "false", 1)
		}
		r := migrationRequest(body)
		r.URL.Path = "/api/nodes/migrate-site"
		if x.name != "anonymous" {
			admin(r)
		}
		if x.name == "key" {
			r.Header.Set("Authorization", "Bearer fixture")
		}
		if x.name == "foreign" {
			r.Header.Set("Origin", "https://other.invalid")
		}
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		if w.Code != x.want {
			t.Errorf("%s got %d", x.name, w.Code)
		}
	}
}

func TestSiteMigrationRequiresBaseline(t *testing.T) {
	isolateRestoreLock(t)
	s, admin := newAPITestServer(t)
	n := store.Node{ID: "ssh-test", Name: "fixture", Host: "site.example.org", Port: 443, SSHPort: 22002, Tunnel: "xhttp-reality", Enabled: true, TunnelCfg: `{"publicKey":"fixture","shortId":"abc123","uuid":"demo"}`}
	if err := s.store.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	list := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/nodes", nil)
	admin(req)
	s.Router().ServeHTTP(list, req)
	var nodes []struct {
		ID        string `json:"id"`
		Available bool   `json:"site_migration"`
	}
	if list.Code != 200 || json.Unmarshal(list.Body.Bytes(), &nodes) != nil || len(nodes) != 1 || nodes[0].ID != n.ID || !nodes[0].Available {
		t.Errorf("missing migration action: %d %#v", list.Code, nodes)
	}
	bin := t.TempDir()
	trace := filepath.Join(bin, "trace")
	t.Setenv("PATH", bin)
	t.Setenv("TRACE", trace)
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte("#!/bin/sh\necho invoked >> \"$TRACE\"\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	dispatch := func() *httptest.ResponseRecorder {
		r := migrationRequest(migrationBody)
		r.URL.Path = "/api/nodes/migrate-site"
		admin(r)
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		return w
	}
	release, err := panelUpdateAcquireLock()
	if err != nil {
		t.Fatal(err)
	}
	busy := dispatch()
	release()
	if busy.Code != 409 || !strings.Contains(busy.Body.String(), "блокиров") {
		t.Errorf("busy: %d %s", busy.Code, busy.Body)
	}
	t.Cleanup(func() { applyJobsMu.Lock(); delete(applyJobs, n.ID); applyJobsMu.Unlock() })
	for _, want := range []string{"MAIN 2.1.0", "Recovery"} {
		if want == "Recovery" {
			if err := s.store.SetSetting("panel_update_checkpoint:2.1.0", "2.1.0"); err != nil {
				t.Fatal(err)
			}
		}
		w := dispatch()
		var receipt map[string]string
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &receipt) != nil || receipt["job_id"] == "" || receipt["status"] != "pending" {
			t.Fatalf("dispatch: %d %s", w.Code, w.Body)
		}
		pollApplyDone(t, n.ID)
		result := migrationJobStatus(n.ID, receipt["job_id"])
		message, _ := result["error"].(string)
		if result["done"] != true || result["kind"] != "node_site" || result["status"] != "error" || !strings.Contains(message, want) {
			t.Fatal(result)
		}
		if current := s.getNode(n.ID); current == nil || current.SSHPort != n.SSHPort || current.TunnelCfg != n.TunnelCfg || current.Port != n.Port || current.Tunnel != n.Tunnel {
			t.Fatal("node changed before preflight")
		}
		if _, err := os.Stat(trace); !os.IsNotExist(err) {
			t.Fatal("SSH before preflight")
		}
	}
}

func TestPendingSiteBlocksNodeChanges(t *testing.T) {
	s, admin := newAPITestServer(t)
	n := store.Node{ID: "ssh-test", Name: "fixture", Host: "site.example.org", Port: 443, SSHPort: 22002, Tunnel: "xhttp-reality", Enabled: true, TunnelCfg: `{"privateKey":"fixture"}`}
	if err := s.store.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	if err := s.store.SetSetting("site_migration_pending:"+n.ID, "unconfirmed"); err != nil {
		t.Fatal(err)
	}
	if e := s.reapplyNodeTunnel(n.ID); e == nil || !strings.Contains(e.Error(), "миграц") {
		t.Fatalf("startup MTU ignored pending site: %v", e)
	}
	for _, route := range []string{"mtu", "tunnel/update", "transport", "retunnel", "migrate-ssh", "delete"} {
		req := migrationRequest(migrationBody)
		req.URL.Path = "/api/nodes/" + route
		admin(req)
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, req)
		if w.Code != 409 || !strings.Contains(w.Body.String(), "миграц") {
			t.Errorf("%s: status %d, response %s", route, w.Code, w.Body)
		}
	}
	if s.getNode(n.ID) == nil {
		t.Fatal("node deleted while migration unresolved")
	}
}

func TestSiteMigrationStoredEndpoint(t *testing.T) {
	s, _ := newAPITestServer(t)
	p := s.paramsFromCfg("xhttp-reality", "site.example.org", 443, `{"siteName":"site.example.org","legacySNI":true,"privateKey":"fixture"}`)
	a, _ := p.NodeInbound()
	b, _ := p.MasterOutbound("node")
	if a["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["dest"] != "127.0.0.1:8443" || b["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)["serverName"] != "cloudflare-dns.com" {
		t.Fatal("MTU rebuild lost migrated endpoints")
	}
}
