package managedbridge

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/xray"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
)

// E2E fixtures. Everything listens on loopback only; no host interfaces,
// firewall or DNS are touched. The destination is virtual inside AWG; Xray
// redirects all fixture traffic to a local echo sink, never to the label IP.
const (
	peerUser = "awg-e2e@example.invalid"
	secret   = "fixture-not-a-production-password"
	exitIP   = "127.0.0.2" // sendThrough: the sink sees this as the request source
)

var (
	peerIP   = netip.MustParseAddr("10.92.0.2") // private source is fine: it is the peer, not a destination
	otherIP  = netip.MustParseAddr("10.92.0.3")
	ruTarget = netip.AddrPortFrom(netip.MustParseAddr("50.0.0.10"), 8443)
)

// fakeAuth is the caller-supplied credential lookup. It models the panel's
// authorizer: set() authorizes a peer, revoke() models the DB failing for a
// revoked peer (lookup returns false), so the bridge stops new flows for it.
type fakeAuth struct {
	mu    sync.Mutex
	creds map[netip.Addr]Credentials
}

func newFakeAuth() *fakeAuth { return &fakeAuth{creds: make(map[netip.Addr]Credentials)} }

func (a *fakeAuth) lookup(_ context.Context, addr netip.Addr) (Credentials, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	c, ok := a.creds[addr]
	return c, ok
}

func (a *fakeAuth) set(addr netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.creds[addr] = Credentials{Username: peerUser, Password: secret}
}

func (a *fakeAuth) revoke(addr netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.creds, addr)
}

// TestE2E_TCP_UDP_Relay proves the full path: AWG client -> gVisor bridge ->
// authenticated SOCKS5 -> Xray freedom(sendThrough) -> echo sink, for both TCP
// CONNECT and UDP ASSOCIATE. The sink echoes the source IP it observes, so a
// response equal to exitIP proves traffic exited via the SOCKS path (the fixture never dials the label IP).
func TestE2E_TCP_UDP_Relay(t *testing.T) {
	sink, _ := newEchoSink(t)
	masterAddr := loopbackPort(t)
	auth := newFakeAuth()
	auth.set(peerIP)
	startMasterSOCKS(t, masterAddr, sink, []string{peerUser})
	client, _ := newAWGPair(t, masterAddr, auth, peerIP)

	assertExit(t, client, ruTarget, exitIP)
}

func TestE2E_DomainRoutingRequiresMatchingIP(t *testing.T) {
	sink, trust := newTLSEcho(t)
	masterAddr := loopbackPort(t)
	auth := newFakeAuth()
	auth.set(peerIP)
	foreign := netip.MustParseAddrPort("50.0.0.11:8443")
	startDomainRoutingMaster(t, masterAddr, sink)
	client, _ := newAWGPair(t, masterAddr, auth, peerIP, fixtureDomainLookup)
	for _, tc := range []struct {
		dst        netip.AddrPort
		host, want string
	}{
		{ruTarget, testDomain, exitIP}, {foreign, testDomain, fixtureNodeExit}, {ruTarget, "missing.ru", fixtureNodeExit},
	} {
		c, err := client.DialContext(t.Context(), "tcp", tc.dst.String())
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		conf := trust.Clone()
		conf.ServerName = tc.host
		cs := tls.Client(c, conf)
		_, err = cs.Write([]byte("exit?"))
		var response [15]byte
		if err == nil {
			_, err = io.ReadFull(cs, response[:])
		}
		c.Close()
		if got := strings.TrimSpace(string(response[:])); err != nil || got != tc.want {
			t.Errorf("host=%s destination=%s exit=%q err=%v, want %s", tc.host, tc.dst, got, err, tc.want)
		}
	}
}

const testDomain = "geo-check.ru"

const fixtureNodeExit = "127.0.0.3"

func fixtureDomainLookup(_ context.Context, _, host string) ([]netip.Addr, error) {
	if host == testDomain+"." {
		return []netip.Addr{ruTarget.Addr()}, nil
	}
	return nil, nil
}

func startDomainRoutingMaster(t *testing.T, masterAddr, sink netip.AddrPort) {
	t.Helper()
	node := exitOutbound(fixtureNodeExit, sink)
	node["tag"] = "node"
	startXray(t, map[string]any{
		"inbounds":  []any{xray.ManagedAWGSOCKSInbound(masterAddr, secret, []string{peerUser})},
		"outbounds": []any{node, exitOutbound(exitIP, sink)},
		"routing": map[string]any{"rules": []any{
			map[string]any{"type": "field", "domain": []string{"domain:ru"}, "sourceIP": []string{xray.ManagedAWGVerifiedSource.String()}, "outboundTag": "direct"},
			map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "node"},
		}},
	})
}

func newTLSEcho(t *testing.T) (netip.AddrPort, *tls.Config) {
	t.Helper()
	server, trust := fixtureTLS(t, []string{testDomain, "missing.ru"}, nil)
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", server)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() { ln.Close(); <-done })
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(3 * time.Second))
			var request [5]byte
			if _, err := io.ReadFull(c, request[:]); err == nil {
				fmt.Fprintf(c, "%-15s", c.RemoteAddr().(*net.TCPAddr).IP)
			}
			c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).AddrPort(), trust
}

// TestE2E_FailClosed proves the bridge never lets traffic escape when the path
// is not explicitly authorized: an unauthorized peer (lookup returns false), a
// protected destination (loopback / private), and a missing SOCKS listener all
// result in no traffic reaching the sink.
func TestE2E_FailClosed(t *testing.T) {
	sink, visits := newEchoSink(t)
	masterAddr := loopbackPort(t)
	auth := newFakeAuth()
	auth.set(peerIP)
	startMasterSOCKS(t, masterAddr, sink, []string{peerUser})
	client, _ := newAWGPair(t, masterAddr, auth, peerIP)

	// Protected destinations are dropped before SOCKS (host / LAN / control plane).
	assertBlocked(t, visits, client, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 9999))
	assertBlocked(t, visits, client, netip.AddrPortFrom(netip.MustParseAddr("10.1.2.3"), 9999))
	assertBlocked(t, visits, client, netip.AddrPortFrom(netip.MustParseAddr("192.168.0.1"), 9999))

	// An unauthorized peer (no credentials) is blocked at the lookup gate.
	unknownClient, _ := newAWGPair(t, masterAddr, auth, otherIP)
	assertBlocked(t, visits, unknownClient, ruTarget)

	// A second authorized peer with its own identity reaches the sink.
	auth.set(otherIP)
	assertExit(t, unknownClient, ruTarget, exitIP)
}

// TestE2E_Revoke proves per-peer revocation: an established flow is terminated,
// new flows for the revoked peer are stopped (lookup fails), and there is no
// lasting deny once the peer is re-authorized.
func TestE2E_Revoke(t *testing.T) {
	sink, visits := newEchoSink(t)
	masterAddr := loopbackPort(t)
	auth := newFakeAuth()
	auth.set(peerIP)
	startMasterSOCKS(t, masterAddr, sink, []string{peerUser})
	client, bridge := newAWGPair(t, masterAddr, auth, peerIP)

	// Open a persistent, working TCP flow.
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	c, err := client.DialContext(ctx, "tcp", ruTarget.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if !echoOnce(t, c, exitIP) {
		t.Fatalf("initial echo failed")
	}

	// Revoke: DB fails for new flows (auth.revoke) AND established flows are
	// cancelled (bridge.Revoke).
	auth.revoke(peerIP)
	bridge.Revoke(peerIP)

	// The established flow must be torn down well before the idle timeout.
	if echoOnce(t, c, exitIP) {
		t.Fatalf("revoked established flow still relayed traffic")
	}

	// New flows for the revoked peer are blocked (lookup returns false).
	assertBlocked(t, visits, client, ruTarget)

	// Re-authorize the peer: no lasting deny, a fresh flow works again.
	auth.set(peerIP)
	assertExit(t, client, ruTarget, exitIP)
}

// TestE2E_CleanClose proves Close is deterministic: with an in-flight flow, it
// cancels and joins every relay goroutine within a bounded time.
func TestE2E_CleanClose(t *testing.T) {
	sink, _ := newEchoSink(t)
	masterAddr := loopbackPort(t)
	auth := newFakeAuth()
	auth.set(peerIP)
	startMasterSOCKS(t, masterAddr, sink, []string{peerUser})
	client, bridge := newAWGPair(t, masterAddr, auth, peerIP)

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	c, err := client.DialContext(ctx, "tcp", ruTarget.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	if !echoOnce(t, c, exitIP) {
		t.Fatalf("initial echo failed")
	}

	done := make(chan error, 1)
	go func() { done <- bridge.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("bridge.Close did not join flows within 5s")
	}
}

// Prove that the production bridge carries a distinct SOCKS account for each
// AWG peer over both protocols, and that stopping an exit cannot leak traffic
// via the master's default outbound.
func TestE2E_SplitExitAndNodeFailure(t *testing.T) {
	sink, visits := newEchoSink(t)
	nodeAddr := loopbackPort(t)
	masterAddr := loopbackPort(t)
	const nodeAccount = "d289b713-1de6-4fe9-8370-42bc4589a736"
	const secondUser = "unassigned-awg@example.invalid"
	const nodeExit = "127.0.0.3"
	const tag = "xkit-awg-managed"
	foreignTarget := netip.MustParseAddrPort("50.0.0.11:8443")
	nodeOut := exitOutbound(nodeExit, sink)
	node := startXray(t, map[string]any{
		"inbounds":  []any{map[string]any{"listen": "127.0.0.1", "port": nodeAddr.Port(), "protocol": "vless", "settings": map[string]any{"decryption": "none", "clients": []any{map[string]any{"id": nodeAccount}}}}},
		"outbounds": []any{nodeOut},
	})
	startMaster := func(guard bool) *core.Instance {
		scope := []string{tag}
		rules := []any{map[string]any{"type": "field", "inboundTag": scope, "ip": []string{ruTarget.Addr().String() + "/32"}, "outboundTag": "direct"},
			map[string]any{"type": "field", "inboundTag": scope, "user": []string{peerUser}, "outboundTag": "node"}}
		if guard {
			rules = append(rules, map[string]any{"type": "field", "inboundTag": scope, "outboundTag": "blackhole"})
		}
		rules = append(rules, map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "direct"})
		return startXray(t, map[string]any{
			"inbounds":  []any{map[string]any{"tag": tag, "listen": "127.0.0.1", "port": masterAddr.Port(), "protocol": "socks", "settings": map[string]any{"auth": "password", "udp": true, "ip": "127.0.0.1", "accounts": []any{map[string]string{"user": peerUser, "pass": secret}, map[string]string{"user": secondUser, "pass": secret}}}}},
			"outbounds": []any{exitOutbound(exitIP, sink), map[string]any{"tag": "blackhole", "protocol": "blackhole"}, map[string]any{"tag": "node", "protocol": "vless", "settings": map[string]any{"vnext": []any{map[string]any{"address": nodeAddr.Addr().String(), "port": nodeAddr.Port(), "users": []any{map[string]any{"id": nodeAccount, "encryption": "none"}}}}}}},
			"routing":   map[string]any{"rules": rules},
		})
	}
	auth := newFakeAuth()
	auth.set(peerIP)
	auth.creds[otherIP] = Credentials{Username: secondUser, Password: secret}
	assigned, _ := newAWGPair(t, masterAddr, auth, peerIP)
	unassigned, _ := newAWGPair(t, masterAddr, auth, otherIP)
	// The negative control detects exactly the leak that the guard prevents.
	control := startMaster(false)
	assertExit(t, unassigned, foreignTarget, exitIP)
	if err := control.Close(); err != nil {
		t.Fatal(err)
	}
	master := startMaster(true)
	assertExit(t, assigned, ruTarget, exitIP)
	assertExit(t, assigned, foreignTarget, nodeExit)
	assertExit(t, unassigned, ruTarget, exitIP)
	assertBlocked(t, visits, unassigned, foreignTarget)
	if err := node.Close(); err != nil {
		t.Fatal(err)
	}
	assertBlocked(t, visits, assigned, foreignTarget)
	assertExit(t, assigned, ruTarget, exitIP)
	if err := master.Close(); err != nil {
		t.Fatal(err)
	}
	assertBlocked(t, visits, assigned, ruTarget)
}

// ---- helpers (ported from the isolated spike, adapted to New()+lookup) ----

func assertExit(t *testing.T, n *netstack.Net, dst netip.AddrPort, expected string) {
	t.Helper()
	for _, network := range []string{"tcp", "udp"} {
		got, err := probe(n, network, dst, 4*time.Second)
		if err != nil || got != expected {
			t.Fatalf("%s %s: exit=%q err=%v, want %s", network, dst, got, err, expected)
		}
		t.Logf("%s %s: sink observed source %s", network, dst, got)
	}
}

func assertBlocked(t *testing.T, visits *atomic.Uint64, n *netstack.Net, dst netip.AddrPort) {
	t.Helper()
	for _, network := range []string{"tcp", "udp"} {
		before := visits.Load()
		if got, err := probe(n, network, dst, 600*time.Millisecond); err == nil {
			t.Fatalf("%s %s: fail-closed violated, exit %s", network, dst, got)
		}
		if visits.Load() != before {
			t.Fatalf("%s %s: sink received traffic though client got no reply", network, dst)
		}
		t.Logf("%s %s: sink untouched (fail-closed)", network, dst)
	}
}

// echoOnce sends "exit?" on an already-open TCP conn and reports whether the
// expected exit IP was echoed back. Returns false on any failure (including the
// connection being closed), which is how revoke teardown is detected.
func echoOnce(t *testing.T, c net.Conn, expected string) bool {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return false
	}
	if _, err := c.Write([]byte("exit?")); err != nil {
		return false
	}
	var resp [15]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return false
	}
	return strings.TrimSpace(string(resp[:])) == expected
}

func probe(n *netstack.Net, network string, dst netip.AddrPort, timeout time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := n.DialContext(ctx, network, dst.String())
	if err != nil {
		return "", err
	}
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", err
	}
	if _, err := c.Write([]byte("exit?")); err != nil {
		return "", err
	}
	var response [15]byte
	// Fixture response is a fixed-width IP, so TCP fragmentation is harmless.
	_, err = io.ReadFull(c, response[:])
	return strings.TrimSpace(string(response[:])), err
}

// newEchoSink starts a TCP+UDP echo server on loopback. It replies to "exit?"
// with the source IP it observes (15-char padded), and counts every incoming
// connection/datagram so negative assertions can prove no traffic arrived.
func newEchoSink(t *testing.T) (netip.AddrPort, *atomic.Uint64) {
	t.Helper()
	visits := new(atomic.Uint64)
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	u, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	go func() {
		for {
			c, err := ln.AcceptTCP()
			if err != nil {
				return
			}
			visits.Add(1)
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(4 * time.Second))
				var request [5]byte
				if _, err := io.ReadFull(c, request[:]); err == nil && string(request[:]) == "exit?" {
					fmt.Fprintf(c, "%-15s", c.RemoteAddr().(*net.TCPAddr).IP)
				}
			}()
		}
	}()
	go func() {
		var request [16]byte
		for {
			n, src, err := u.ReadFromUDPAddrPort(request[:])
			if err != nil {
				return
			}
			visits.Add(1)
			if string(request[:n]) == "exit?" {
				u.WriteToUDPAddrPort([]byte(fmt.Sprintf("%-15s", src.Addr().Unmap())), src)
			}
		}
	}()
	return addr, visits
}

func loopbackPort(t *testing.T) netip.AddrPort {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).AddrPort()
}

// exitOutbound builds an Xray freedom outbound that sends through exitIP and
// redirects every connection to the sink, so the sink observes exitIP as the
// source regardless of the requested destination.
func exitOutbound(source string, sink netip.AddrPort) map[string]any {
	return map[string]any{
		"tag": "direct", "protocol": "freedom", "sendThrough": source,
		"settings": map[string]any{"redirect": sink.String(), "finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}}},
	}
}

// startMasterSOCKS starts an Xray SOCKS5 inbound (password auth, UDP on) with a
// freedom exit to the sink via exitIP. users lists the SOCKS account names.
func startMasterSOCKS(t *testing.T, addr netip.AddrPort, sink netip.AddrPort, users []string) *core.Instance {
	t.Helper()
	accounts := make([]any, 0, len(users))
	for _, u := range users {
		accounts = append(accounts, map[string]string{"user": u, "pass": secret})
	}
	return startXray(t, map[string]any{
		"inbounds": []any{map[string]any{
			"listen": "127.0.0.1", "port": addr.Port(), "protocol": "socks",
			"settings": map[string]any{"auth": "password", "ip": "127.0.0.1", "udp": true, "accounts": accounts},
		}},
		"outbounds": []any{exitOutbound(exitIP, sink), map[string]any{"tag": "deny", "protocol": "blackhole"}},
		"routing":   map[string]any{"rules": []any{map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": "direct"}}},
	})
}

func startXray(t *testing.T, cfg map[string]any) *core.Instance {
	t.Helper()
	cfg["log"] = map[string]any{"loglevel": "error"}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := core.StartInstance("json", data)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { inst.Close() })
	return inst
}

// newAWGPair builds an in-process AmneziaWG client/server pair with the managed
// bridge as the server's tun device. The external AWG transport runs over
// in-memory channel binds; no real UDP listener, host interface or root is
// needed.
func newAWGPair(t *testing.T, proxyAddr netip.AddrPort, auth *fakeAuth, ip netip.Addr, resolve ...lookupIPFunc) (*netstack.Net, *Bridge) {
	t.Helper()
	params, err := amnezia.GenParams()
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := New(proxyAddr, params.MTU, auth.lookup)
	if len(resolve) != 0 && err == nil {
		bridge.resolveIP = resolve[0]
	}
	if err != nil {
		t.Fatal(err)
	}
	clientTun, client, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, params.MTU)
	if err != nil {
		t.Fatal(err)
	}
	binds := bindtest.NewChannelBinds()
	logger := device.NewLogger(device.LogLevelError, "managed-bridge e2e: ")
	serverDev := device.NewDevice(bridge, binds[0], logger)
	clientDev := device.NewDevice(clientTun, binds[1], logger)
	t.Cleanup(serverDev.Close)
	t.Cleanup(clientDev.Close)
	serverPriv, serverPub := testKey(t)
	clientPriv, clientPub := testKey(t)
	options := fmt.Sprintf("jc=%d\njmin=%d\njmax=%d\ns1=%d\ns2=%d\ns3=%d\ns4=%d\nh1=%s\nh2=%s\nh3=%s\nh4=%s\nrandom_trailers=true\n",
		params.Jc, params.Jmin, params.Jmax, params.S1, params.S2, params.S3, params.S4, params.H1, params.H2, params.H3, params.H4)
	if err := serverDev.IpcSet(fmt.Sprintf("private_key=%s\n%spublic_key=%s\nallowed_ip=%s/32\n", serverPriv, options, clientPub, ip)); err != nil {
		t.Fatal(err)
	}
	if err := serverDev.Up(); err != nil {
		t.Fatal(err)
	}
	// ChannelBind endpoint 2 is binds[1]'s IPv4 destination; no real UDP listener.
	if err := clientDev.IpcSet(fmt.Sprintf("private_key=%s\n%spublic_key=%s\nallowed_ip=0.0.0.0/0\nendpoint=127.0.0.1:2\n", clientPriv, options, serverPub)); err != nil {
		t.Fatal(err)
	}
	if err := clientDev.Up(); err != nil {
		t.Fatal(err)
	}
	return client, bridge
}

func testKey(t *testing.T) (string, string) {
	t.Helper()
	private, public, err := amnezia.GenKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	toHex := func(s string) string {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(b)
	}
	return toHex(private), toHex(public)
}
