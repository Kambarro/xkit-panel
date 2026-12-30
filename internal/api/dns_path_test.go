package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/miekg/dns"
)

func dnsPathFixture(t *testing.T) (*Server, *pathSlot, store.Node) {
	t.Helper()
	s, slot, n := auditRoute(t, "ipv4", "ws-tls")
	n.Host, n.Enabled, n.SSHPort, n.TunnelCfg = "node.example", true, 2222, `{"uuid":"fixture","sni":"tls.example"}`
	if err := s.store.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	pref, _ := json.Marshal(pathPreference{Mode: "ipv4", Active: "ipv4", Host: n.Host, Transport: n.Tunnel, Port: n.Port})
	if err := s.store.SetSetting(pathKey(n.ID), string(pref)); err != nil {
		t.Fatal(err)
	}
	p := tunnel.Params{Host: n.Host, Port: n.Port, Transport: tunnel.WSTLS, SNI: "tls.example", UUID: "fixture"}
	ob, _ := p.MasterOutbound(n.ID)
	cfg, _ := json.Marshal(map[string]any{"outbounds": []any{ob}})
	s.cascadeChecks = &cascadeChecks{snapshot: func(context.Context) ([]byte, error) { return cfg, nil }, check: func(context.Context, map[string]any, int, nodesapi.CascadeAttempt, bool) (time.Duration, error) {
		return time.Millisecond, nil
	}}
	s.nodePaths.Store(n.ID, slot)
	s.pathOps.install = func(context.Context, string, map[string]any) error { t.Fatal("installed unproven address"); return nil }
	return s, slot, n
}

func TestDNSPathNoProof(t *testing.T) {
	s, slot, n := dnsPathFixture(t)
	// A previous survey and a positive quality sample are not DNS leases.
	slot.paths.IPv4.State = "verified"
	s.history(n, slot).IPv4.History.Record(time.Now(), true, time.Millisecond, false)
	ctx, stop := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer stop()
	if _, err := s.selectPath(ctx, slot, n, "ipv4", false); !errors.Is(err, errHealthUnknown) {
		t.Fatalf("missing proof: %v", err)
	}
}

func TestDNSPathNoSwitchOnUnknown(t *testing.T) {
	s, slot, n := dnsPathFixture(t)
	pref, _ := json.Marshal(pathPreference{Mode: "auto", Active: "ipv4", Host: n.Host, Transport: n.Tunnel, Port: n.Port})
	if err := s.store.SetSetting(pathKey(n.ID), string(pref)); err != nil {
		t.Fatal(err)
	}
	s.pathOps.resolve = func(_ context.Context, host, family string) map[string]time.Time {
		if family == "ipv4" {
			return nil
		}
		return map[string]time.Time{"2001:db8::1": time.Now().Add(time.Minute)}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := s.selectPath(ctx, slot, n, "auto", false); !errors.Is(err, errHealthUnknown) {
		t.Fatalf("switched on DNS uncertainty: %v", err)
	}
}

func TestDNSPathLease(t *testing.T) {
	s, slot, n := dnsPathFixture(t)
	ip := slot.endpoint
	until := time.Now().Add(60 * time.Second)
	lookups, checks, installs := 0, 0, 0
	s.pathOps.resolve = func(_ context.Context, host, family string) map[string]time.Time {
		if host != n.Host {
			t.Fatal("wrong DNS name")
		}
		if family != "ipv4" {
			return nil
		}
		lookups++
		if lookups > 1 {
			return nil
		}
		return map[string]time.Time{ip: until, "192.0.2.2": until}
	}
	s.pathOps.install = func(ctx context.Context, id string, ob map[string]any) error {
		if id != n.ID || ob["settings"].(map[string]any)["address"] != ip {
			t.Fatal("wrong endpoint")
		}
		if end, ok := ctx.Deadline(); !ok || end.After(until) {
			t.Error("installation can outlive TTL")
		}
		installs++
		return nil
	}
	s.cascadeChecks.check = func(ctx context.Context, ob map[string]any, port int, stage nodesapi.CascadeAttempt, fresh bool) (time.Duration, error) {
		checks++
		if checks == 1 && !fresh {
			t.Fatal("reused a warm transport")
		}
		return time.Millisecond, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	probe := func() error { _, err := s.selectPath(ctx, slot, n, "ipv4", false); return err }
	if err := probe(); err != nil {
		t.Fatal(err)
	}
	entry := slot.dns.entries["ipv4"]
	if entry.IP != ip || !entry.until.Equal(until) || len(slot.dns.entries) != 1 || entry.valid(until) {
		t.Fatalf("bad lease: %+v", entry)
	}
	// Simulate missing management and stale inventory. HTTPS must still run.
	slot.checked = time.Time{}
	slot.paths = nodesapi.NodePaths{}
	s.pathOps.discover = func(context.Context, string, string) nodesapi.NodePaths {
		t.Fatal("management contacted during valid lease")
		return nodesapi.NodePaths{}
	}
	if err := probe(); err != nil || lookups != 1 || checks != 2 || installs != 2 {
		t.Fatalf("live lease: %v %d %d %d", err, lookups, checks, installs)
	}
	entry.renew = time.Now().Add(-time.Second)
	slot.dns.entries["ipv4"] = entry
	if err := probe(); err != nil || lookups != 2 || !slot.dns.entries["ipv4"].until.Equal(until) {
		t.Fatalf("renewal changed trust without DNS: %v", err)
	}
	slot.checked = time.Now()
	entry.until = time.Now().Add(-time.Second)
	slot.dns.entries["ipv4"] = entry
	if err := probe(); !errors.Is(err, errHealthUnknown) || installs != 3 || checks != 3 {
		t.Fatalf("stale endpoint tested: %v", err)
	}
	if s.getNode(n.ID).Host != n.Host || s.getNode(n.ID).SSHPort != n.SSHPort {
		t.Fatal("management identity changed")
	}
	restart := &Server{store: s.store, pathOps: s.pathOps, cascadeChecks: s.cascadeChecks}
	if len(restart.pathSlot(n.ID).dns.entries) != 0 {
		t.Fatal("restart retained trust")
	}
}

func TestDNSPathMovedOrDeleted(t *testing.T) {
	for _, kind := range []string{"port", "transport", "keys", "host", "disabled", "deleted", "outbound"} {
		t.Run(kind, func(t *testing.T) {
			s, slot, n := dnsPathFixture(t)
			s.pathOps.resolve = func(_ context.Context, _ string, f string) map[string]time.Time {
				return map[string]time.Time{slot.endpoint: time.Now().Add(time.Minute)}
			}
			s.cascadeChecks.check = func(context.Context, map[string]any, int, nodesapi.CascadeAttempt, bool) (time.Duration, error) {
				replacement := n
				switch kind {
				case "port":
					replacement.Port++
				case "transport":
					replacement.Tunnel = "hysteria2"
				case "keys":
					replacement.TunnelCfg = `{"uuid":"new","sni":"tls.example"}`
				case "host":
					replacement.Host = "moved.example"
				case "disabled":
					replacement.Enabled = false
				case "deleted":
					if _, err := s.store.DB().Exec(`DELETE FROM nodes WHERE id=?`, n.ID); err != nil {
						t.Fatal(err)
					}
					return time.Millisecond, nil
				case "outbound":
					s.cascadeChecks.snapshot = func(context.Context) ([]byte, error) { return []byte(`{"outbounds":[]}`), nil }
				}
				if err := s.store.UpsertNode(replacement); err != nil {
					t.Fatal(err)
				}
				return time.Millisecond, nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if _, err := s.selectPath(ctx, slot, n, "ipv4", false); !errors.Is(err, errHealthUnknown) || len(slot.dns.entries) != 0 {
				t.Fatalf("identity change accepted: %v", err)
			}
		})
	}
}

func TestDNSPathRefreshReplacement(t *testing.T) {
	s, slot, n := dnsPathFixture(t)
	p, err := s.preference(n.ID)
	if err != nil {
		t.Fatal(err)
	}
	ip := slot.endpoint
	bad := true
	s.cascadeChecks.check = func(_ context.Context, ob map[string]any, _ int, _ nodesapi.CascadeAttempt, fresh bool) (time.Duration, error) {
		if !fresh {
			t.Fatal("refresh used warm transport")
		}
		if bad || ob["settings"].(map[string]any)["address"] == "192.0.2.2" {
			return 0, errors.New("private error")
		}
		return time.Millisecond, nil
	}
	s.pathOps.resolve = func(_ context.Context, _ string, f string) map[string]time.Time {
		return map[string]time.Time{ip: time.Now().Add(time.Minute), "192.0.2.2": time.Now().Add(time.Minute)}
	}
	refresh := func() string {
		d, e := s.beginDNSPath(t.Context(), slot, n, p, p.Mode)
		if e != nil {
			t.Fatal(e)
		}
		d.refresh(t.Context())
		return slot.dns.entries["ipv4"].IP
	}
	if refresh() != "" {
		t.Fatal("cached failed probe")
	}
	bad = false
	if refresh() != ip {
		t.Fatal("missing active proof")
	}
	ip = "192.0.2.3"
	bad = true
	if refresh() != "" {
		t.Fatal("withdrew DNS record but retained trust")
	}
	bad = false
	if refresh() != ip || slot.endpoint == ip || slot.installed != nil || slot.history != nil {
		t.Fatal("refresh altered selection or missed second address")
	}
}

func TestDNSPathNATAndIdentity(t *testing.T) {
	s, slot, n := dnsPathFixture(t)
	// The local DNAT destination is not the public address proved by DNS.
	slot.paths.IPv4.Node = "10.0.0.4"
	s.pathOps.resolve = func(context.Context, string, string) map[string]time.Time {
		return map[string]time.Time{slot.endpoint: time.Now().Add(time.Minute)}
	}
	s.cascadeChecks.check = func(context.Context, map[string]any, int, nodesapi.CascadeAttempt, bool) (time.Duration, error) {
		t.Fatal("tested unregistered address")
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err := s.selectPath(ctx, slot, n, "ipv4", false); !errors.Is(err, errHealthUnknown) {
		t.Fatal(err)
	}
	for _, tr := range []tunnel.Transport{tunnel.TCPReality, tunnel.XHTTPReality, tunnel.WSTLS, tunnel.Hysteria2, tunnel.GRPCTLS} {
		p := tunnel.Params{Host: n.Host, Transport: tr, Port: n.Port, UUID: "fixture", SNI: n.Host, ShortID: "1122", PublicKey: "key", Hy2Pass: "pass", Hy2Obfs: "mask", MTU: 1400}
		n.Tunnel = string(tr)
		n.TunnelCfg = `{"uuid":"fixture","sni":"node.example","shortId":"1122","publicKey":"key","hy2Pass":"pass","hy2Obfs":"mask"}`
		ob, e := p.MasterOutbound(n.ID)
		if e != nil {
			t.Fatal(e)
		}
		matches := func() bool {
			raw, _ := json.Marshal(map[string]any{"outbounds": []any{ob}})
			_, ok := dnsPathIdentity(raw, n, 1400, "auto")
			return ok
		}
		if matches() != (tr != tunnel.GRPCTLS) {
			t.Fatalf("unexpected support: %s", tr)
		}
		dst := ob["settings"].(map[string]any)
		dst["address"] = "other.example"
		if matches() {
			t.Fatal("used management host instead of tunnel endpoint")
		}
		dst["address"] = n.Host
		st := ob["streamSettings"].(map[string]any)
		if tls, ok := st["tlsSettings"].(map[string]any); ok {
			tls["allowInsecure"] = true
		} else {
			st["realitySettings"].(map[string]any)["publicKey"] = "different"
		}
		if matches() {
			t.Fatal("untrusted outbound")
		}
	}
}

func TestDNSPathBoundedTTL(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	for _, ttl := range []uint32{0, 1, 100, 300, 301, 1 << 31} {
		m := new(dns.Msg).SetQuestion("a.example.", dns.TypeA)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "a.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: ips[0].AsSlice()}}
		now := time.Now()
		answers := dnsPathAnswers(m, ips, now)
		if answers == nil || answers["192.0.2.1"].After(now.Add(300*time.Second)) || (ttl == 0 || ttl >= 1<<31) && answers["192.0.2.1"].After(now) {
			t.Errorf("TTL %d: %v", ttl, answers)
		}
	}
}

func TestDNSPathAccess(t *testing.T) {
	s, owner := newAPITestServer(t)
	if err := s.store.UpsertNode(store.Node{ID: "a", Host: "node.example", Enabled: true, Tunnel: "ws-tls", Port: 443}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"legacy", `{"id":"a","action":"refresh"}`, 200}, {"anonymous", `{}`, 401}, {"mixed", `{}`, 403}, {"foreign", `{}`, 403}, {"destination", `{"id":"a","action":"refresh","ip":"192.0.2.1"}`, 400}, {"duplicate", `{"id":"a","action":"refresh","action":"status"}`, 400}, {"query", `{"id":"a","action":"refresh"}`, 400}, {"missing", `{"id":"none","action":"refresh"}`, 404}, {"unknown", `{"id":"a","action":"apply"}`, 400}, {"case", `{"ID":"a","action":"status"}`, 400}} {
		r := migrationRequest(tc.body)
		r.URL.Path = "/api/nodes/dns-path"
		if tc.name != "anonymous" {
			owner(r)
		}
		switch tc.name {
		case "foreign":
			r.Header.Set("Origin", "https://other.invalid")
		case "mixed":
			r.Header.Set("Authorization", "Bearer bad")
		case "query":
			r.URL.RawQuery = "action=refresh"
		}
		w := httptest.NewRecorder()
		s.nodeDNSPath(w, r)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d", tc.name, w.Code)
		}
		if tc.name == "legacy" && (!strings.Contains(w.Body.String(), `"state":"disabled"`) || !strings.Contains(w.Body.String(), `"entries":[]`)) {
			t.Fatal(w.Body.String())
		}
	}
}
