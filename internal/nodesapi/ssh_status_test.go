package nodesapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestSSHHistoryBoundaries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var h SSHHistory
		n := store.Node{ID: "a", Host: "node.invalid", SSHPort: 12345, Enabled: true, Health: "down"}
		ep := sshEndpoint{n.ID, n.Host, n.SSHPort}
		first := time.Now()
		time.Sleep(time.Second)
		second := time.Now()
		h.record(ep, second, "available")
		time.Sleep(time.Second)
		for _, target := range []sshEndpoint{ep, {n.ID, n.Host, 22}} {
			if s := h.record(target, first, "unavailable"); s.Status != "unavailable" || s.CheckedAt != time.Now().Unix() {
				t.Error("late command lost its own result", s)
			}
		}
		if s := h.For(n); s.Status != "available" || s.CheckedAt != second.Unix() {
			t.Fatal("late command overwrote status", s)
		}
		for _, other := range []store.Node{{ID: "a", Host: "other.invalid", SSHPort: 12345}, {ID: "b", Host: n.Host, SSHPort: 12345}, {ID: "a", Host: n.Host, SSHPort: 22}} {
			if s := h.For(other); s.Status != "unknown" || s.CheckedAt != 0 {
				t.Fatal("SSH carried over to a different target", s)
			}
		}
		time.Sleep(time.Hour - time.Second)
		if s := h.For(n); s.Status != "unknown" || s.CheckedAt != second.Unix() {
			t.Fatal("stale login presented as fresh", s)
		}
		c, cancel := context.WithCancel(t.Context())
		cancel()
		if sshOutcome(c, nil) != "unknown" || sshOutcome(t.Context(), errors.New("local")) != "unknown" {
			t.Fatal("local error or cancellation used as proof")
		}
	})
}

func TestDiagnosticSSHFallback(t *testing.T) {
	n := camoTarget{host: "node.invalid", ssh: 31234}
	first := netip.MustParseAddr("192.0.2.1")
	second := netip.MustParseAddr("192.0.2.2")
	third := netip.MustParseAddr("192.0.2.3")
	for _, tc := range []struct {
		name   string
		ips    []netip.Addr
		ip     netip.Addr
		report string
	}{
		{"report", []netip.Addr{first, second, third}, second, "\nxray\nport\n\n"},
		{"login only", []netip.Addr{first, third}, netip.Addr{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			provisionFixture(t, `
	echo call >>"$TRACE"
	case "$*" in
	  *root@192.0.2.1*) echo agent; exit 7;;
	  *root@192.0.2.2*) printf 'xray\nport\n'; exit 0;;
	  *) exit 255;;
	esac`)
			resolve := func(context.Context, string, string) ([]netip.Addr, error) { return tc.ips, nil }
			ip, report, status := n.diagnosticSSH(t.Context(), "tcp-reality", 443, false, true, resolve)
			trace, err := os.ReadFile(os.Getenv("TRACE"))
			if err != nil || string(trace) != "call\ncall\n" || ip != tc.ip || report != tc.report || status != "available" {
				t.Fatalf("calls=%q err=%v ip=%v report=%q status=%s", trace, err, ip, report, status)
			}
		})
	}
}

func TestSSHRemoteCommandFailure(t *testing.T) {
	st := provisionFixture(t, `exit 7`)
	n := store.Node{ID: "a", Host: "node.invalid", SSHPort: 31234, Health: "alive", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	var h SSHHistory
	a := NewDeps(Deps{Store: st, SSHHistory: &h})
	if _, err := a.SSHEnabledTarget(t.Context(), n.ID, n.Host, n.SSHPort, "false"); err == nil || h.For(n).Status != "available" {
		t.Fatal("failed remote command treated as missing SSH")
	}
}

func TestSyncCamoIndependentOfVPN(t *testing.T) {
	st := provisionFixture(t, `exit 255`)
	for _, n := range []store.Node{
		{ID: "off", Host: "off.invalid", Health: "alive"},
		{ID: "pending", Host: "pending.invalid", Enabled: true, Health: "provisioning"},
		{ID: "incomplete", Host: "incomplete.invalid", Enabled: true, Health: "down"},
		{ID: "installed", Name: "installed", Host: "node.invalid", Enabled: true, Health: "down", Tunnel: "hysteria2", TunnelCfg: `{}`, Port: 443, SSHPort: 31555},
	} {
		if err := st.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}
	// A pending operation must still block publication, regardless of VPN health.
	if err := st.SetSetting(sitePendingPrefix+"installed", "pending"); err != nil {
		t.Fatal(err)
	}
	old := camoCustomSource
	t.Cleanup(func() { camoCustomSource = old })
	camoCustomSource = func() string { return "fixture" }
	synced, rows := New(st).SyncCamoToNodes()
	if !synced {
		t.Fatal("custom site ignored")
	}
	if len(rows) != 1 || rows[0].Node != "installed" || rows[0].OK || rows[0].Skipped || rows[0].Error != "сначала подтвердите результат миграции сайта или смены транспорта ноды" {
		t.Fatalf("wrong CAMO eligibility or lock: %+v", rows)
	}
}

func TestSSHCheckLateResult(t *testing.T) {
	st := provisionFixture(t, `echo call >>"$TRACE"; exit 255`)
	n := store.Node{ID: "a", Host: "node.invalid", SSHPort: 31234, Port: 443, Tunnel: "hysteria2", Health: "alive", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	var h SSHHistory
	a := NewDeps(Deps{Store: st, SSHHistory: &h})
	w := httptest.NewRecorder()
	a.checkNode(w, httptest.NewRequest("GET", "/api/nodes/check?id=a&full=1", nil), func(context.Context, string, string) ([]netip.Addr, error) {
		// A newer check finishes while the first one is still resolving the host.
		h.record(sshEndpoint{n.ID, n.Host, n.SSHPort}, time.Now(), "available")
		return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
	})
	var got struct {
		SSHState
		Checks []struct {
			Name string
			OK   bool
		}
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || len(got.Checks) == 0 || got.Checks[0].Name != "SSH доступ" || got.Checks[0].OK || got.Status != "unavailable" || got.CheckedAt == 0 {
		t.Fatal(w.Body.String())
	}
	if trace, err := os.ReadFile(os.Getenv("TRACE")); err != nil || string(trace) != "call\n" || h.For(n).Status != "available" {
		t.Fatal("late check retried or replaced newer history", string(trace), err, h.For(n))
	}
}

func TestSSHCheckRejectsChangedTarget(t *testing.T) {
	st := provisionFixture(t, `printf 'xray\nport\n'`)
	n := store.Node{ID: "a", Host: "127.0.0.1", SSHPort: 31234, Port: 443, Tunnel: "hysteria2", Health: "alive", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	var h SSHHistory
	a := NewDeps(Deps{Store: st, SSHHistory: &h, CheckRoute: func(context.Context, store.Node, string) (time.Duration, bool) {
		n.SSHPort = 32000
		if err := st.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
		return time.Millisecond, true
	}})
	w := httptest.NewRecorder()
	a.Check(w, httptest.NewRequest("GET", "/api/nodes/check?id=a&full=1", nil))
	if w.Code != 409 || h.For(n).Status != "unknown" {
		t.Fatal("stale diagnostic after SSH port change", w.Code)
	}
}
