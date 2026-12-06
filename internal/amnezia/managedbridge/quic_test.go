package managedbridge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	quic "github.com/apernet/quic-go"
)

const quicALPN = "awg-bridge-fixture"
const quicHost = "quic.example.invalid"

func quicConfig() *quic.Config {
	// Use the RFC 9000 minimum QUIC Initial size, leaving room for IP/UDP
	// headers within the fixture's AWG MTU. DPLPMTUD is not under test here.
	return &quic.Config{InitialPacketSize: 1200, DisablePathMTUDiscovery: true}
}

func newQUICSink(t *testing.T) (netip.AddrPort, *tls.Config) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{quicHost},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{quicALPN},
	}, quicConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); l.Close(); <-done })
	go func() {
		defer close(done)
		for {
			c, err := l.Accept(ctx)
			if err != nil {
				return
			}
			serveQUIC(ctx, c)
		}
	}()
	return l.Addr().(*net.UDPAddr).AddrPort(), &tls.Config{
		ServerName: quicHost, RootCAs: roots, NextProtos: []string{quicALPN},
	}
}

func serveQUIC(parent context.Context, c *quic.Conn) {
	// The client closes the connection after reading; the listener also owns
	// and closes accepted connections on shutdown.
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	s, err := c.AcceptStream(ctx)
	if err != nil {
		return
	}
	defer s.Close()
	deadline, _ := ctx.Deadline()
	s.SetDeadline(deadline)
	var request [5]byte
	if _, err := io.ReadFull(s, request[:]); err == nil && string(request[:]) == "exit?" {
		fmt.Fprintf(s, "%-15s", c.RemoteAddr().(*net.UDPAddr).IP)
	}
}

func assertQUICExit(t *testing.T, n *netstack.Net, dst netip.AddrPort, trust *tls.Config, expected string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	u, err := n.ListenUDPAddrPort(netip.AddrPortFrom(peerIP, 0))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	c, err := quic.Dial(ctx, u, net.UDPAddrFromAddrPort(dst), trust, quicConfig())
	if err != nil {
		t.Fatalf("QUIC %s: handshake: %v", dst, err)
	}
	defer c.CloseWithError(0, "")
	s, err := c.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	s.SetDeadline(deadline)
	if _, err := s.Write([]byte("exit?")); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var response [15]byte
	if _, err := io.ReadFull(s, response[:]); err != nil {
		t.Fatalf("QUIC %s: чтение ответа: %v", dst, err)
	}
	if got := strings.TrimSpace(string(response[:])); got != expected {
		t.Fatalf("QUIC %s: exit=%q, хотели %s", dst, got, expected)
	}
	t.Logf("QUIC %s: источник, увиденный приёмником: %s", dst, expected)
}

// Exercise QUIC through the production bridge without external DNS or sockets.
func TestE2E_QUICRelay(t *testing.T) {
	sink, trust := newQUICSink(t)
	masterAddr := loopbackPort(t)
	auth := newFakeAuth()
	auth.set(peerIP)
	startMasterSOCKS(t, masterAddr, sink, []string{peerUser})
	client, _ := newAWGPair(t, masterAddr, auth, peerIP)
	assertQUICExit(t, client, ruTarget, trust, exitIP)
}
