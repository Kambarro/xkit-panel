package managedbridge

import (
	"context"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// loopbackUpstream is a valid upstream for New in unit tests.
var loopbackUpstream = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 1080)

func dummyLookup(context.Context, netip.Addr) (Credentials, bool) { return Credentials{}, false }

func TestNewValidation(t *testing.T) {
	cases := []struct {
		name     string
		upstream netip.AddrPort
		mtu      int
		lookup   func(context.Context, netip.Addr) (Credentials, bool)
		wantErr  bool
	}{
		{"good", loopbackUpstream, 1280, dummyLookup, false},
		{"mtu minimum", loopbackUpstream, 576, dummyLookup, false},
		{"mtu maximum", loopbackUpstream, 1500, dummyLookup, false},
		{"nil lookup", loopbackUpstream, 1280, nil, true},
		{"mtu too small", loopbackUpstream, 575, dummyLookup, true},
		{"mtu too large", loopbackUpstream, 1501, dummyLookup, true},
		{"non-loopback upstream", netip.AddrPortFrom(netip.MustParseAddr("8.8.8.8"), 1080), 1280, dummyLookup, true},
		{"ipv6 upstream", netip.AddrPortFrom(netip.MustParseAddr("::1"), 1080), 1280, dummyLookup, true},
		{"zero port", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0), 1280, dummyLookup, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := New(tc.upstream, tc.mtu, tc.lookup)
			if tc.wantErr {
				if err == nil {
					b.Close()
					t.Fatalf("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			b.Close()
		})
	}
}

func TestProtectedDestination(t *testing.T) {
	cases := []struct {
		ip      string
		want    bool
		comment string
	}{
		{"127.0.0.1", true, "loopback / control plane"},
		{"127.255.255.255", true, "loopback /8"},
		{"10.0.0.1", true, "RFC 1918 private"},
		{"172.16.0.1", true, "RFC 1918 private"},
		{"172.31.255.255", true, "RFC 1918 private /12 upper"},
		{"192.168.1.1", true, "RFC 1918 private"},
		{"169.254.1.1", true, "link-local"},
		{"100.64.0.1", true, "shared / CGNAT"},
		{"0.0.0.1", true, "this host"},
		{"192.0.0.1", true, "IETF protocol assignments"},
		{"198.18.0.1", true, "benchmarking"},
		{"198.19.255.255", true, "benchmarking /15 upper"},
		{"224.0.0.1", true, "multicast"},
		{"239.255.255.255", true, "multicast /4 upper"},
		{"240.0.0.1", true, "reserved"},
		{"255.255.255.255", true, "limited broadcast"},
		// Public IPs are allowed; documentation-only ranges are not.
		{"8.8.8.8", false, "public"},
		{"1.1.1.1", false, "public"},
		{"192.0.2.10", true, "TEST-NET-1 documentation"},
		{"198.51.100.10", true, "TEST-NET-2 documentation"},
		{"203.0.113.10", true, "TEST-NET-3 documentation"},
		{"172.32.0.1", false, "just outside RFC 1918 /12"},
		{"11.0.0.1", false, "just outside 10/8"},
	}
	for _, tc := range cases {
		t.Run(tc.ip, func(t *testing.T) {
			ip := netip.MustParseAddr(tc.ip)
			if got := isProtectedDestination(ip); got != tc.want {
				t.Fatalf("isProtectedDestination(%s)=%v, want %v (%s)", tc.ip, got, tc.want, tc.comment)
			}
		})
	}
	// Non-IPv4 (IPv6) is always protected: IPv6 is unsupported and dropped.
	if !isProtectedDestination(netip.MustParseAddr("2001:db8::1")) {
		t.Fatalf("IPv6 must be protected (dropped)")
	}
}

// mkID builds a transport endpoint id where RemoteAddress is the peer source and
// LocalAddress is the destination the peer wants to reach.
func mkID(src, dst netip.Addr, dport uint16) stack.TransportEndpointID {
	return stack.TransportEndpointID{
		LocalAddress:  tcpip.AddrFromSlice(dst.AsSlice()),
		LocalPort:     dport,
		RemoteAddress: tcpip.AddrFromSlice(src.AsSlice()),
		RemotePort:    50000,
	}
}

func TestRouteDenyListAndSlot(t *testing.T) {
	b, err := New(loopbackUpstream, 1280, dummyLookup)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	peer := netip.MustParseAddr("10.92.0.2") // private source is fine: it is the peer, not a destination

	// Protected destinations must be denied and must NOT consume a slot.
	for _, dst := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.1.1", "224.0.0.1", "240.0.0.1", "255.255.255.255"} {
		before := len(b.slots)
		_, _, ok := b.route(mkID(peer, netip.MustParseAddr(dst), 443))
		if ok {
			t.Fatalf("route to protected %s was accepted", dst)
		}
		if len(b.slots) != before {
			t.Fatalf("route to protected %s consumed a slot", dst)
		}
	}

	// Allowed public destinations are accepted and consume exactly one slot.
	for _, dst := range []string{"8.8.8.8", "1.1.1.1", "11.0.0.1"} {
		before := len(b.slots)
		_, _, ok := b.route(mkID(peer, netip.MustParseAddr(dst), 443))
		if !ok {
			t.Fatalf("route to allowed %s was denied", dst)
		}
		if len(b.slots) != before+1 {
			t.Fatalf("route to allowed %s did not consume one slot: before=%d after=%d", dst, before, len(b.slots))
		}
		b.releaseSlot()
		if len(b.slots) != before {
			t.Fatalf("releaseSlot did not return the slot")
		}
	}

	// IPv6 destination is denied (no IPv6 support in slice).
	_, _, ok := b.route(mkID(peer, netip.MustParseAddr("2001:db8::1"), 443))
	if ok {
		t.Fatalf("route to IPv6 destination was accepted")
	}

	// IPv6 source is denied.
	_, _, ok = b.route(mkID(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("8.8.8.8"), 443))
	if ok {
		t.Fatalf("route from IPv6 source was accepted")
	}

	// After Close, route denies everything (context done).
	b.Close()
	_, _, ok = b.route(mkID(peer, netip.MustParseAddr("8.8.8.8"), 443))
	if ok {
		t.Fatalf("route accepted after Close")
	}
}

func TestWriteDropsNonIPv4(t *testing.T) {
	b, err := New(loopbackUpstream, 1280, dummyLookup)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()

	before := len(b.slots)
	// An IPv6 frame (version nibble 6) and an empty frame must be dropped before
	// hitting the netstack, so no flow (and thus no slot) is ever acquired.
	ipv6 := make([]byte, 40) // first byte 0x00; set version 6
	ipv6[0] = 0x60
	if n, err := b.Write([][]byte{ipv6, nil}, 0); err != nil || n != 2 {
		t.Fatalf("Write returned (%d, %v), want (2, nil)", n, err)
	}
	if len(b.slots) != before {
		t.Fatalf("IPv6 Write consumed a slot: before=%d after=%d", before, len(b.slots))
	}
	// A non-IPv4 first nibble (e.g. 0x0f) is also dropped.
	junk := []byte{0x0f, 0x00, 0x00, 0x00}
	if n, err := b.Write([][]byte{junk}, 0); err != nil || n != 1 {
		t.Fatalf("Write of junk returned (%d, %v), want (1, nil)", n, err)
	}
	if len(b.slots) != before {
		t.Fatalf("junk Write consumed a slot")
	}
}

func TestResolveCredentialsLengthValidation(t *testing.T) {
	peer := netip.MustParseAddr("10.92.0.2")
	cases := []struct {
		name string
		c    Credentials
		ok   bool
	}{
		{"good", Credentials{Username: "user", Password: "pass"}, true},
		{"empty username", Credentials{Username: "", Password: "pass"}, false},
		{"empty password", Credentials{Username: "user", Password: ""}, false},
		{"username too long", Credentials{Username: string(make([]byte, 256)), Password: "pass"}, false},
		{"password too long", Credentials{Username: "user", Password: string(make([]byte, 256))}, false},
		{"max length ok", Credentials{Username: string(make([]byte, 255)), Password: string(make([]byte, 255))}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := New(loopbackUpstream, 1280, func(context.Context, netip.Addr) (Credentials, bool) { return tc.c, tc.ok })
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			// resolveCredentials is unexported; ctx here is the bridge ctx (alive).
			_, got := b.resolveCredentials(b.ctx, peer)
			if got != tc.ok {
				t.Fatalf("resolveCredentials ok=%v, want %v", got, tc.ok)
			}
		})
	}

	// lookup returning ok=false is propagated as not-ok.
	b, _ := New(loopbackUpstream, 1280, func(context.Context, netip.Addr) (Credentials, bool) { return Credentials{}, false })
	defer b.Close()
	if _, ok := b.resolveCredentials(b.ctx, peer); ok {
		t.Fatalf("resolveCredentials should be false when lookup returns false")
	}
}
