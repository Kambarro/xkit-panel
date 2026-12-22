package api

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/store"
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
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{target.Addr()}, nil, params.MTU)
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
