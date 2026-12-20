package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/systemapi"
)

// openTestStore — свежая БД во временном каталоге для изолированного теста.
func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// TestServerInfoHandler — GET /api/server/info отдаёт ssh_port/domain/public_ip/
// panel_version/os/kernel/install_date. Version/IP подставлены через поля Server
// и кеш systemapi (без сети).
func TestServerInfoHandler(t *testing.T) {
	stubServerIPs(t, systemapi.PublicIPs{V4: systemapi.PublicAddress{IP: "203.0.113.42", Status: "ok"}, V6: systemapi.PublicAddress{IP: "2001:db8::1", Status: "ok"}})

	st := openTestStore(t)
	if err := st.SetSetting("ssh_port", "22222"); err != nil {
		t.Fatal(err)
	}
	s := &Server{store: st, version: "1.7.7-test", domain: "vpn.example.com"}

	req := httptest.NewRequest(http.MethodGet, "/api/server/info", nil)
	rec := httptest.NewRecorder()
	s.serverInfo(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var info map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&info); err != nil {
		t.Fatal(err)
	}
	if info["ssh_port"] != "22222" {
		t.Errorf("ssh_port=%v; want 22222", info["ssh_port"])
	}
	if info["domain"] != "vpn.example.com" {
		t.Errorf("domain=%v; want vpn.example.com", info["domain"])
	}
	if info["public_ipv4"] != "203.0.113.42" || info["public_ipv6"] != "2001:db8::1" || info["public_ipv6_status"] != "ok" {
		t.Fatal(info)
	}
	if info["public_ip"] != "203.0.113.42" {
		t.Errorf("public_ip=%v; want 203.0.113.42", info["public_ip"])
	}
	if info["panel_version"] != "1.7.7-test" {
		t.Errorf("panel_version=%v; want 1.7.7-test", info["panel_version"])
	}
	for _, k := range []string{"os", "kernel", "install_date"} {
		if _, ok := info[k]; !ok {
			t.Errorf("поле %s отсутствует в ответе", k)
		}
	}
}

// TestServerInfoDefaultsTo22 — без settings и без файла ssh_port → «22».
func TestServerInfoDefaultsTo22(t *testing.T) {
	stubServerIPs(t, systemapi.PublicIPs{V4: systemapi.PublicAddress{Status: "absent"}, V6: systemapi.PublicAddress{Status: "error"}})

	st := openTestStore(t)
	s := &Server{store: st, version: "v", domain: "d"}

	req := httptest.NewRequest(http.MethodGet, "/api/server/info", nil)
	rec := httptest.NewRecorder()
	s.serverInfo(rec, req)
	var info map[string]any
	json.NewDecoder(rec.Body).Decode(&info)
	if info["public_ipv4_status"] != "absent" || info["public_ipv6_status"] != "error" || info["public_ip"] != "" {
		t.Fatal(info)
	}
	if info["ssh_port"] != "22" {
		t.Errorf("ssh_port=%v; want 22 (default)", info["ssh_port"])
	}
}

// TestServerInfoExposesSSHPortFromSettings — settings ssh_port имеет приоритет.
func TestServerInfoExposesSSHPortFromSettings(t *testing.T) {
	stubServerIPs(t, systemapi.PublicIPs{V6: systemapi.PublicAddress{IP: "2001:db8::1", Status: "ok"}})
	st := openTestStore(t)
	if err := st.SetSetting("ssh_port", "33333"); err != nil {
		t.Fatal(err)
	}
	s := &Server{store: st, version: "v", domain: "d"}
	req := httptest.NewRequest(http.MethodGet, "/api/server/info", nil)
	rec := httptest.NewRecorder()
	s.serverInfo(rec, req)
	var info map[string]any
	json.NewDecoder(rec.Body).Decode(&info)
	if info["public_ip"] != "2001:db8::1" {
		t.Fatal(info)
	}
	if info["ssh_port"] != "33333" {
		t.Errorf("ssh_port=%v; want 33333 (from settings)", info["ssh_port"])
	}
}

// TestNodesResponseIncludesSSHPort — /api/nodes отдаёт ssh_port каждой ноды.
func TestNodesResponseIncludesSSHPort(t *testing.T) {
	st := openTestStore(t)
	if err := st.UpsertNode(store.Node{ID: "n1", Host: "node.example", SSHPort: 22222, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	s := &Server{store: st}
	req := httptest.NewRequest(http.MethodGet, "/api/nodes", nil)
	rec := httptest.NewRecorder()
	s.nodes(rec, req)
	var out []map[string]any
	json.NewDecoder(rec.Body).Decode(&out)
	if len(out) != 1 || out[0]["ssh_port"] != float64(22222) {
		t.Fatalf("nodes ssh_port: %+v", out)
	}
}

func stubServerIPs(t *testing.T, ips systemapi.PublicIPs) {
	t.Helper()
	old, legacy := systemapi.FetchPublicIPs, systemapi.FetchPublicIP
	systemapi.FetchPublicIPs = func() systemapi.PublicIPs { return ips }
	systemapi.FetchPublicIP = func() string { t.Fatal("unexpected SSH IP lookup"); return "" }
	t.Cleanup(func() { systemapi.FetchPublicIPs, systemapi.FetchPublicIP = old, legacy })
}
