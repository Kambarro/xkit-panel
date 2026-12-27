package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/miekg/dns"
)

func TestAWGPathLive(t *testing.T) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := udp.LocalAddr().(*net.UDPAddr).Port
	udp.Close()
	priv, _, err := amnezia.GenKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	clientPriv, pub, err := amnezia.GenKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	params, err := amnezia.GenParams()
	if err != nil {
		t.Fatal(err)
	}
	params.MTU = 1280
	node, err := amnezia.NewServer(amnezia.ServerConfig{PrivKey: priv, Port: port, Params: params})
	if err != nil {
		t.Fatal(err)
	}
	target := netip.MustParseAddrPort("10.9.0.1:443")
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{target.Addr(), netip.MustParseAddr("1.1.1.1")}, nil, params.MTU)
	if err != nil {
		t.Fatal(err)
	}
	if err = node.StartUserspace(tun, []amnezia.Peer{{PublicKey: pub, Address: "10.9.0.2/32"}}); err != nil {
		t.Fatal(err)
	}
	defer node.Stop()
	ln, err := stack.ListenTCPAddrPort(target)
	if err != nil {
		t.Fatal(err)
	}
	var failNext atomic.Bool
	var requests atomic.Int32
	var stall atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if stall.Swap(false) {
			close(entered)
			<-release
		}
		if failNext.Swap(false) {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(200)
	}))
	ts.Listener.Close()
	ts.Listener = ln
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	endpoint := func(ip string) string { return net.JoinHostPort(ip, strconv.Itoa(port)) }
	cfg := amnezia.ClientConfig{PrivKey: clientPriv, PeerPubKey: node.PubKey(), Params: params, Endpoint: endpoint("127.0.0.1")}
	client, err := amnezia.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer client.Stop()
	id := t.Name()
	c := &awgCascade{nodeID: id, client: client, running: true, nodePort: port, pathTarget: awgPathTarget{address: target.String(), serverName: "example.com", roots: roots}}
	cascadesMu.Lock()
	cascades[id] = c
	cascadesMu.Unlock()
	defer func() { cascadesMu.Lock(); delete(cascades, id); cascadesMu.Unlock() }()
	if os.Getenv("XKIT_CASCADE_NETNS") == "yes" {
		t.Run("cascade", func(t *testing.T) { testAWGCascadePath(t, c, stack) })
	}
	check := func(ip string) {
		t.Helper()
		if !client.Running() || !strings.Contains(client.UAPI(), "endpoint="+endpoint(ip)+"\n") {
			t.Fatal("wrong live peer endpoint", ip)
		}
	}
	s := &Server{}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if _, err = s.switchAWGPath(ctx, id, "127.0.0.2"); !errors.Is(err, errAWGPrimaryHealthy) || requests.Load() != 1 {
		t.Fatalf("healthy guard: %v requests=%d", err, requests.Load())
	}
	check("127.0.0.1")
	failNext.Store(true)
	if dt, err := s.switchAWGPath(ctx, id, "127.0.0.2"); err != nil || dt <= 0 {
		t.Fatalf("switch: %v %v", dt, err)
	}
	check("127.0.0.2")
	failNext.Store(true)
	if _, err = s.switchAWGPath(ctx, id, "127.0.0.3"); err == nil || failNext.Load() {
		t.Fatal("expected failed HTTPS response on candidate")
	}
	check("127.0.0.2")
	c.pathTarget.serverName = "wrong.invalid"
	if _, err = s.switchAWGPath(ctx, id, "127.0.0.3"); err == nil {
		t.Fatal("untrusted TLS accepted")
	}
	check("127.0.0.2")
	c.pathTarget.serverName = "example.com"
	if _, err = s.switchAWGPath(ctx, id, "::1"); err != nil {
		t.Fatal(err)
	}
	check("::1")
	for _, bad := range []string{"localhost", "127.0.0.1:99", "::1%lo", "127.0.0.1\nremove=true"} {
		if _, err = s.switchAWGPath(ctx, id, bad); err == nil {
			t.Fatal("accepted invalid address")
		}
	}
	check("::1")
	before := requests.Load()
	if _, err = s.switchAWGPath(ctx, id, ""); err != nil || requests.Load() != before {
		t.Fatal("restore should not depend on HTTPS", err)
	}
	check("127.0.0.1")
	if _, err = s.switchAWGPathExplicit(ctx, id, "127.0.0.2"); err != nil || requests.Load() != before+1 {
		t.Fatal("explicit choice should probe only the selected peer", err)
	}
	check("127.0.0.2")
	failNext.Store(true)
	if _, err = s.switchAWGPathExplicit(ctx, id, "127.0.0.1"); err == nil {
		t.Fatal("failed explicit selection accepted")
	}
	check("127.0.0.2")
	if _, err = s.switchAWGPathExplicit(ctx, id, ""); err != nil {
		t.Fatal(err)
	}
	check("127.0.0.1")

	t.Run("fullNodeCheck", func(t *testing.T) {
		st := testStoreAPI(t)
		if err := st.UpsertNode(store.Node{ID: id, Host: "127.0.0.1", Port: 443, Tunnel: "tcp-reality", Enabled: true}); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertAWGCascade(store.AWGCascade{NodeID: id, Port: port, Enabled: true}); err != nil {
			t.Fatal(err)
		}
		srv := &Server{store: st}
		stubNodeCheckSSH(t, port)
		for _, want := range []bool{true, false} {
			failNext.Store(!want)
			start := requests.Load()
			assertFullNodeCheck(t, srv, id, want)
			if requests.Load() != start+1 {
				t.Fatal("expected one HTTPS request through AWG")
			}
			check("127.0.0.1")
		}
	})
	// The client must stay available while the new path awaits a reply.
	stall.Store(true)
	defer close(release)
	waiting, abort := context.WithCancel(ctx)
	defer abort()
	done := make(chan error, 1)
	go func() {
		_, err := s.switchAWGPathExplicit(waiting, id, "127.0.0.2")
		done <- err
	}()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	check("127.0.0.2")
	if !c.mu.TryLock() {
		t.Fatal("status mutex held across HTTPS")
	}
	c.mu.Unlock()
	if _, err = s.switchAWGPathExplicit(ctx, id, ""); err == nil {
		t.Fatal("overlapping change accepted")
	}
	abort()
	select {
	case err = <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal("expected cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled probe did not return")
	}
	check("127.0.0.1")
}

// The DNS server and both HTTPS names exist only inside the peer's netstack.
func testAWGCascadePath(t *testing.T, c *awgCascade, stack *netstack.Net) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	links, err := net.Interfaces()
	must(err)
	if len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("not in isolated lab")
	}
	hosts := []string{"connectivitycheck.gstatic.com", "cp.cloudflare.com", "detectportal.firefox.com"}
	u, err := stack.ListenUDPAddrPort(netip.MustParseAddrPort("1.1.1.1:53"))
	must(err)
	defer u.Close()
	var resolved [3]atomic.Bool
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := u.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dns.Msg
			if q.Unpack(buf[:n]) != nil || len(q.Question) != 1 {
				continue
			}
			r := new(dns.Msg).SetReply(&q)
			name := q.Question[0].Name
			if i := slices.Index(hosts, strings.TrimSuffix(name, ".")); i >= 0 && q.Question[0].Qtype == dns.TypeA {
				resolved[i].Store(true)
				r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(1, 1, 1, 1)}}
			}
			b, _ := r.Pack()
			u.WriteTo(b, addr)
		}
	}()
	cert, err := tls.LoadX509KeyPair("/run/cert", "/run/key")
	must(err)
	var drift, changed, outage atomic.Bool
	hits := make(chan string, 16)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == hosts[2] {
			if r.RequestURI != "/success.txt" || r.Method != "GET" || r.TLS.ServerName != r.Host {
				t.Error("wrong fallback URL or SNI")
			}
			if !outage.Load() {
				w.WriteHeader(503)
				return
			}
			fmt.Fprint(w, "success\n")
			return
		}
		if r.Method != "GET" || r.RequestURI != "/generate_204" || r.TLS.ServerName != r.Host || !slices.Contains(hosts, r.Host) {
			t.Error("wrong HTTPS request")
		}
		hits <- r.Host
		if drift.Load() {
			changed.Store(true)
		}
		if r.Host == hosts[0] || outage.Load() {
			w.WriteHeader(302)
			return
		}
		w.WriteHeader(204)
	}))
	ts.Listener.Close()
	ts.Listener, err = stack.ListenTCPAddrPort(netip.MustParseAddrPort("1.1.1.1:443"))
	must(err)
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	ts.StartTLS()
	defer ts.Close()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	defer ln.Close()
	c.socksLn, c.socksPort = ln, ln.Addr().(*net.TCPAddr).Port
	var reject atomic.Bool
	var refused atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if !reject.Load() {
				go c.handleSocks(conn)
				continue
			}
			conn.SetDeadline(time.Now().Add(time.Second))
			var b [4]byte
			io.ReadFull(conn, b[:3])
			conn.Write([]byte{5, 0})
			if _, err := io.ReadFull(conn, b[:]); err == nil && b == [4]byte{5, 1, 0, 3} {
				refused.Add(1)
			}
			conn.Close()
		}
	}()
	s := &Server{store: testStoreAPI(t), cascadeChecks: &cascadeChecks{https: nodesapi.CheckCascadeHTTPS,
		matches: func(_ context.Context, id string, ob map[string]any, dynamic bool) (bool, error) {
			return !changed.Load() && !dynamic && id == c.nodeID && ob["settings"].(map[string]any)["port"] == c.socksPort, nil
		}}}
	n := store.Node{ID: c.nodeID, Host: "127.0.0.1", Enabled: true, Port: 443, Tunnel: "awg"}
	must(s.store.UpsertNode(n))
	must(s.store.UpsertAWGCascade(store.AWGCascade{NodeID: n.ID, Port: c.nodePort, Enabled: true}))
	t.Run("recheck", func(t *testing.T) { testCascadeFailureRecheck(t, s, n) })
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	reject.Store(true)
	if known, ok, d := s.probeNodePath(ctx, n); !known || ok || d != 0 || refused.Load() != 3 || len(hits) != 0 {
		t.Errorf("SOCKS CONNECT bypassed: known=%t ok=%t refused=%d hits=%d", known, ok, refused.Load(), len(hits))
	}
	reject.Store(false)
	for len(hits) > 0 {
		<-hits
	}
	slot := s.pathSlot(n.ID)
	slot.active, slot.endpoint, slot.checked = "ipv4", n.Host, time.Now()
	slot.paths.IPv4 = nodesapi.AddressPath{Node: n.Host, State: "ready"}
	pref, _ := json.Marshal(pathPreference{Mode: "ipv4", Active: "ipv4", Host: n.Host, Port: n.Port, Transport: "awg"})
	must(s.store.SetSetting(pathKey(n.ID), string(pref)))
	for range 2 {
		if known, ok, d := s.probeNodePath(ctx, n); !known || !ok || d <= 0 {
			t.Fatalf("AWG selected path known=%t ok=%t latency=%v", known, ok, d)
		}
	}
	if !resolved[0].Load() || !resolved[1].Load() || len(hits) != 3 || <-hits != hosts[1] || <-hits != hosts[0] || <-hits != hosts[1] {
		t.Error("wrong target order, DNS or redirect handling")
	}
	outage.Store(true)
	if d, e := s.probeActiveAWG(ctx, n.ID, 1); e != nil || d <= 0 || !resolved[2].Load() {
		t.Fatal("AWG fallback not verified", d, e)
	}
	outage.Store(false)
	drift.Store(true)
	if d, e := s.probeActiveAWG(ctx, n.ID, 1); !changed.Load() || !errors.Is(e, errHealthUnknown) || d != 0 {
		t.Error("changed AWG outbound accepted as proof")
	}
	drift.Store(false)
	changed.Store(false)
	pref, _ = json.Marshal(pathPreference{Mode: "auto", Active: "ipv4", Host: n.Host, Port: n.Port, Transport: "awg"})
	must(s.store.SetSetting(pathKey(n.ID), string(pref)))
	checks := 0
	s.cascadeChecks.matches = func(context.Context, string, map[string]any, bool) (bool, error) {
		checks++
		return checks != 2, nil
	}
	if known, ok, d := s.probeNodePath(ctx, n); known || ok || d != 0 || checks != 2 {
		t.Error("changed AWG outbound retried as a path failure")
	}
	s.cascadeChecks.https = func(ctx context.Context, target nodesapi.CascadeAttempt, dial func(context.Context, string) (net.Conn, error)) (time.Duration, error) {
		d, err := nodesapi.CheckCascadeHTTPS(ctx, target, dial)
		if err == nil {
			cascadesMu.Lock()
			delete(cascades, n.ID)
			cascadesMu.Unlock()
		}
		return d, err
	}
	defer func() { cascadesMu.Lock(); cascades[n.ID] = c; cascadesMu.Unlock() }()
	if known, ok, d := s.probeNodePath(ctx, n); known || ok || d != 0 {
		t.Error("changed AWG cascade recorded as a measurement")
	}
}
