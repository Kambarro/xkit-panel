package nodesapi

import (
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func TestDNSFenceTransportAndProvision(t *testing.T) {
	st := provisionFixture(t, `echo invoked >> "$TRACE"; exit 1`)
	n := store.Node{ID: "edge", Name: "Fixture", Host: "edge.example", Port: 8443, SSHPort: 22, Enabled: true, Health: "alive", Tunnel: "ws-tls", TunnelCfg: `{}`}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	a := New(st)
	var apply func() error
	a.StartApplyJob = func(id, kind string, run func() error) (string, bool) { apply = run; return id, true }
	request := func() int {
		w := httptest.NewRecorder()
		a.ChangeTransport(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"edge","transport":"ws"}`)))
		return w.Code
	}
	if request() != 202 || apply == nil {
		t.Fatal("transport not queued")
	}
	if err := st.SetSetting("exit_dns_decision_v1:edge", "unreadable"); err != nil {
		t.Fatal(err)
	}
	if err := apply(); !errors.Is(err, ErrDNSUnconfirmed) {
		t.Errorf("queued transport: %v", err)
	}
	if _, err := a.nodeSite(t.Context(), n.ID, "repair"); !errors.Is(err, ErrDNSUnconfirmed) {
		t.Errorf("site repair: %v", err)
	}
	if err := a.MigrateLegacySSH(n.ID); !errors.Is(err, ErrDNSUnconfirmed) {
		t.Errorf("SSH migration: %v", err)
	}
	if err := (&TransportSwitch{API: a}).ApplyTransportPlan(TransportPlan{ID: n.ID}, nil, nil); !errors.Is(err, ErrDNSUnconfirmed) {
		t.Errorf("transport plan: %v", err)
	}
	wTunnel := httptest.NewRecorder()
	a.UpdateTunnel(wTunnel, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"edge"}`)))
	if wTunnel.Code != 409 || !strings.Contains(wTunnel.Body.String(), "DNS") {
		t.Errorf("tunnel update: %d", wTunnel.Code)
	}
	if request() != 409 {
		t.Error("accepted second transport")
	}
	if err := a.ApplyTransport(n.ID, tunnel.WSTLS); !errors.Is(err, ErrDNSUnconfirmed) {
		t.Errorf("direct transport: %v", err)
	}
	if a.ProvisionNode(n.ID, n.Name, "DE", n.Host, 22, 8443, n.Tunnel, "root", "", "fixture", 0) {
		t.Error("reinstalled")
	}
	done := make(chan struct{}, 1)
	a.ProvisionError = func(string, string) { done <- struct{}{} }
	w := httptest.NewRecorder()
	a.AddNode(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"host":"EDGE.example:2222","country":"DE","ssh_key":"fixture"}`)))
	if w.Code == 200 {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("unexpected install stuck")
		}
	}
	if w.Code != 409 || !strings.Contains(w.Body.String(), "DNS") {
		t.Errorf("duplicate host: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(os.Getenv("TRACE")); !os.IsNotExist(err) {
		t.Error("attempted external changes")
	}
	if _, err := st.ExitDNSFingerprint(n.ID); err != nil {
		t.Fatal("endpoint became ambiguous", err)
	}
}
