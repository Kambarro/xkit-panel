package api

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// A full key retains the legacy operation, but cannot take over a CAMO
// listener nor opt into a port change or sharing via the new contract.
func TestTransportAPILegacyProtectedPort(t *testing.T) {
	s, admin := newAPITestServer(t)
	const id = "node-legacy-web"
	before := store.Node{ID: id, Name: "Lab", Enabled: true, Health: "alive", Host: "site.example.org", Tunnel: "hysteria2", Port: 443, SSHPort: 22002, TunnelCfg: `{"siteManaged":true}`}
	if err := s.store.UpsertNode(before); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { applyJobsMu.Lock(); delete(applyJobs, id); applyJobsMu.Unlock() })
	key := createKeyNamed(t, s, admin, "test", "full")
	t.Setenv("PATH", t.TempDir())
	post := func(text string) int {
		return serveWithKey(t, s, "POST", "/api/nodes/transport", key, func(r *http.Request) {
			r.Header.Set("Content-Type", "application/json")
			r.Body = io.NopCloser(strings.NewReader(text))
			r.ContentLength = int64(len(text))
		}).Code
	}
	if code := post(`{"id":"node-legacy-web","transport":"tcp-reality","port":443,"shared_443":true,"confirm":true,"revision":"` + strings.Repeat("a", 64) + `"}`); code != 403 {
		t.Fatalf("shared must require owner: %d", code)
	}
	if code := post(`{"id":"node-legacy-web","transport":"tcp-reality"}`); code != 202 {
		t.Fatal("legacy job not accepted", code)
	}
	if failed, reason := pollApplyDone(t, id); !failed || !strings.Contains(reason, "зарезервирован") {
		t.Fatal("legacy request was not stopped by web port protection")
	}
	got := s.getNode(id)
	if got == nil || got.Port != before.Port || got.Tunnel != before.Tunnel || got.TunnelCfg != before.TunnelCfg {
		t.Fatal("legacy operation changed protected node")
	}
}
