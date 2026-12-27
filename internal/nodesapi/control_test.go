package nodesapi

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestControlToggle(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	a := New(st)
	n := store.Node{ID: "A", Name: "West", Host: "192.0.2.1", SSHPort: 12345, Port: 8443, Tunnel: "ws-tls", TunnelCfg: `{"sni":"example.org"}`, Health: "alive", Enabled: true}
	save := func(n store.Node) {
		t.Helper()
		if err := st.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}
	save(n)
	ctl := a
	ctx := t.Context()
	if ctl.ToggleConfirmed(ctx, n) {
		t.Fatal("last node")
	}
	other := n
	other.ID = "B"
	other.Name = "East"
	other.Host = "192.0.2.2"
	save(other)
	stale := n
	stale.SSHPort++
	if ctl.ToggleConfirmed(ctx, stale) {
		t.Fatal("stale endpoint")
	}
	if !ctl.ToggleConfirmed(ctx, n) || ctl.ToggleConfirmed(ctx, n) || ctl.ToggleConfirmed(ctx, other) {
		t.Fatal("CAS or last guard")
	}
	n.Enabled = false
	if err := st.SetNodeBilling(n.ID, 1, 1, 1); err != nil {
		t.Fatal(err)
	}
	if err := st.AddNodeTraffic(n.ID, 2<<30); err != nil {
		t.Fatal(err)
	}
	if ctl.ToggleConfirmed(ctx, n) {
		t.Fatal("enabled over budget")
	}
	if err := st.ResetNodeBillingPeriod(n.ID, time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if !ctl.ToggleConfirmed(ctx, n) {
		t.Fatal("enable")
	}
}

func TestControlDiagnostics(t *testing.T) {
	st := providerStore(t)
	n := store.Node{ID: "d", Host: "192.0.2.3", Name: "west", Health: "down", SSHPort: 12345, Port: 8443, Tunnel: "ws-tls", TunnelCfg: "{}", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	if err := os.WriteFile(dir+"/ssh", []byte("#!/bin/sh\nexit 255\n"), 0700); err != nil {
		t.Fatal(err)
	}
	vpn := 0
	a := NewDeps(Deps{Store: st, CheckRoute: func(ctx context.Context, target store.Node, ip string) (time.Duration, bool) {
		vpn++
		return time.Second, target.ID == n.ID && target.Port == n.Port
	}})
	ctl := a
	ssh, d, up, err := ctl.CheckAccess(t.Context(), n)
	if err != nil || !up || d != time.Second || ssh.Status != "unavailable" {
		t.Fatal(ssh, d, up, err)
	}
	stale := n
	stale.Port++
	if _, _, _, err := ctl.CheckAccess(t.Context(), stale); err == nil || vpn != 1 {
		t.Fatal("stale probe")
	}
	released := false
	r := ctl.Compare(t.Context(), n, func(id string) func() { return func() { released = true } })
	if r.ErrorCode != "ssh_unavailable" || !r.Done || !r.Isolated || !released || SurveyRunning(n.ID) {
		t.Fatal(r)
	}
	if r := ctl.Compare(t.Context(), stale, nil); r.Done || r.Error == "" {
		t.Fatal("used prior report", r)
	}
}
