package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/miekg/dns"
)

func TestDNSAWGObservation(t *testing.T) {
	s, c, stack := dnsCascade(t)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c.socksLn, c.socksPort = ln, ln.Addr().(*net.TCPAddr).Port
	go c.socksServe()
	matches := 0
	var drift bool
	s.cascadeChecks = &cascadeChecks{https: nodesapi.CheckCascadeHTTPS,
		matches: func(_ context.Context, id string, ob map[string]any, dynamic bool) (bool, error) {
			matches++
			return (!drift || matches == 1) && id == c.nodeID && !dynamic && ob["settings"].(map[string]any)["port"] == c.socksPort, nil
		}}
	var numeric atomic.Int32
	var live atomic.Bool
	live.Store(true)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" || r.TLS.ServerName != "example.com" {
			t.Error("wrong numeric control request")
		}
		numeric.Add(1)
		if !live.Load() {
			w.WriteHeader(503)
		}
	}))
	ts.Listener.Close()
	ts.Listener, err = stack.ListenTCPAddrPort(netip.MustParseAddrPort("1.1.1.1:443"))
	if err != nil {
		t.Fatal(err)
	}
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	c.pathTarget = awgPathTarget{address: "1.1.1.1:443", serverName: "example.com", roots: roots}

	names := []string{"connectivitycheck.gstatic.com.", "cp.cloudflare.com.", "detectportal.firefox.com."}
	var seen [3]atomic.Int32
	var resolve, fallback, silent atomic.Bool
	answer := func(q *dns.Msg) *dns.Msg {
		name := q.Question[0].Name
		if name == "example.com." { // manual diagnostics are independent
			return cascadeAnswer(q)
		}
		i := slices.Index(names, name)
		if i < 0 {
			t.Errorf("unexpected DNS query %s", name)
			return nil
		}
		seen[i].Add(1)
		if silent.Load() {
			return nil
		}
		if resolve.Load() || i == 2 && fallback.Load() {
			return cascadeAnswer(q)
		}
		return new(dns.Msg).SetRcode(q, dns.RcodeNameError)
	}
	serveCascadeDNS(t, stack, "1.1.1.1", answer)
	var silentPrimary atomic.Bool
	serveCascadeDNS(t, stack, "192.0.2.54", func(q *dns.Msg) *dns.Msg {
		if silentPrimary.Load() {
			return nil
		}
		return answer(q)
	})
	n := s.getNode(c.nodeID)
	probe := func(skip string, known, ok bool) balancer.ProbeObservation {
		t.Helper()
		matches = 0
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		got := s.observeNodePath(ctx, *n)
		if ctx.Err() != nil || matches != 2 || got.Skip != skip || got.Known != known || got.OK != ok || (got.RTT > 0) != ok {
			t.Fatalf("observation=%+v matches=%d ctx=%v; want skip=%q known=%v ok=%v", got, matches, ctx.Err(), skip, known, ok)
		}
		return got
	}
	probe("dns_exit", false, false)
	if numeric.Load() != 1 || seen[0].Load() == 0 || seen[1].Load() == 0 || seen[2].Load() == 0 {
		t.Fatal("missing numeric proof or skipped a control name")
	}
	silent.Store(true)
	probe("dns_exit", false, false)
	silent.Store(false)
	c.installDNS([]string{"192.0.2.54"})
	probe("dns_exit", false, false)
	live.Store(false)
	probe("", true, false) // no numeric proof: keep confirmed failure
	live.Store(true)
	drift = true
	probe(balancer.PathChanged, false, false)
	drift = false
	before := numeric.Load()
	resolve.Store(true)
	probe("", true, false) // resolved but TCP refused
	if numeric.Load() != before {
		t.Fatal("TCP failure diagnosed as DNS")
	}
	resolve.Store(false)
	silent.Store(true)
	probe("dns_exit", false, false)
	silent.Store(false)
	if report, err := s.checkAWGDNS(t.Context(), c.nodeID); err != nil || report.System.Status != "ok" {
		t.Fatal("independent diagnostics failed", report, err)
	}
	if after := s.getNode(c.nodeID); after.Health != n.Health || after.HealthFails != n.HealthFails {
		t.Fatal("manual diagnostics or observation wrote health")
	}
	slot := s.pathSlot(c.nodeID)
	slot.active, slot.endpoint, slot.checked = "ipv4", n.Host, time.Now()
	slot.paths.IPv4 = nodesapi.AddressPath{Node: n.Host, State: "ready"}
	pref, _ := json.Marshal(pathPreference{Mode: "auto", Active: "ipv4", Host: n.Host, Port: n.Port, Transport: "awg"})
	if err := s.store.SetSetting(pathKey(n.ID), string(pref)); err != nil {
		t.Fatal(err)
	}
	n.Health = "unverified"
	bad := probe("dns_exit", false, false)
	if bad.Route == [32]byte{} {
		t.Fatal("no AWG route identity")
	}
	if os.Getenv("XKIT_CASCADE_NETNS") == "yes" {
		cert, err := tls.LoadX509KeyPair("/run/cert", "/run/key")
		if err != nil {
			t.Fatal(err)
		}
		control := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if resolve.Load() && r.TLS.ServerName == r.Host && r.URL.Path == "/generate_204" {
				w.WriteHeader(204)
				return
			}
			if r.Host+"." != names[2] || r.TLS.ServerName != r.Host || r.URL.Path != "/success.txt" {
				t.Error("wrong fallback")
			}
			w.Write([]byte("success\n"))
		}))
		control.Listener.Close()
		control.Listener, err = stack.ListenTCPAddrPort(netip.MustParseAddrPort("192.0.2.53:443"))
		if err != nil {
			t.Fatal(err)
		}
		control.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		control.StartTLS()
		defer control.Close()
		fallback.Store(true)
		before = numeric.Load()
		for range 3 {
			if got := probe("", true, true); got.Route != bad.Route || numeric.Load() != before {
				t.Fatal("fallback did not recover the same AWG path")
			}
		}
		// With the standard five-second budget, the first HTTPS target still
		// has time to use the configured spare resolver after a two-second loss.
		if err := s.store.SetSetting(pathKey(n.ID), `{"mode":"legacy"}`); err != nil {
			t.Fatal(err)
		}
		c.installDNS([]string{"192.0.2.54", "1.1.1.1"})
		resolve.Store(true)
		silentPrimary.Store(true)
		third := seen[2].Load()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		if got := s.observeNodePath(ctx, *n); !got.OK || got.Route == [32]byte{} || seen[2].Load() != third {
			t.Fatal("spare DNS lost the first HTTPS target", got)
		}
	}
}
