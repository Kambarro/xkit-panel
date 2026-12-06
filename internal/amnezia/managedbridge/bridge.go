// Package managedbridge implements a userspace AmneziaWG tunnel device that
// relays peer traffic to an authenticated local Xray SOCKS5 upstream over
// loopback only (TCP CONNECT and UDP ASSOCIATE).
//
// The Bridge implements tun.Device and is owned by an AmneziaWG device. AWG has
// already authenticated each peer and enforced its allowed_ip at the crypto
// boundary; the bridge maps a peer's tunnel source address to SOCKS5 credentials
// via a caller-supplied lookup (which may consult the panel's authorizer /
// SQLite) and enforces a destination deny-list so host, control-plane and LAN
// traffic can never be reached through the SOCKS path. IPv6 is unsupported and
// dropped hard.
//
// Resource model: every relayed flow (TCP stream or UDP association) acquires
// one of a fixed pool of slots on the synchronous routing boundary, before any
// SOCKS dial or credential lookup. The lookup itself runs in the per-flow
// goroutine, never on AWG's device receive path. Established flows are
// cancellable per peer via Revoke and are joined on Close.
package managedbridge

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// Tuning constants. Values are deliberately conservative; they bound resource
// use and latency without depending on host interfaces or firewall.
const (
	bridgeNIC = tcpip.NICID(1)

	// flowLimit bounds the number of concurrently relayed flows (TCP streams +
	// UDP associations). It is the primary defense against endpoint / resource
	// spin under overload: once saturated, new flows are dropped at the
	// synchronous routing boundary before any SOCKS dial or DB lookup.
	flowLimit = 256

	// handshakeTimeout bounds the SOCKS5 TCP dial + method negotiation + request
	// reply. The upstream is loopback, so this is a generous ceiling.
	handshakeTimeout = 10 * time.Second

	// idleTimeout is the per-direction inactivity deadline for TCP streams and
	// UDP associations. It is reset on every successful read, so active
	// long-lived sessions survive while idle flows are reaped and their slots
	// returned.
	idleTimeout = 5 * time.Minute

	// maxFlowLifetime is a hard ceiling on a single flow regardless of activity,
	// as a leak safety net. Normal termination is driven by the bridge context
	// (Close/Revoke) or natural EOF; this only catches runaway flows.
	maxFlowLifetime = 2 * time.Hour

	// credMaxLen is the SOCKS5 username/password maximum (RFC 1929: 1..255
	// octets each). Credentials outside this range are rejected.
	credMaxLen = 255

	// mtuMin / mtuMax bound the tunnel MTU. 576 is the IPv4 minimum MTU, 1500
	// is Ethernet. AWG's fixed 1280 sits comfortably inside.
	mtuMin = 576
	mtuMax = 1500

	// channelQSize is the gVisor channel link outbound queue depth.
	channelQSize = 256
)

// Credentials are the SOCKS5 username/password bound to a peer for the lifetime
// of a single flow. They are resolved once per flow from the caller's lookup and
// never re-read on the device's synchronous receive path.
type Credentials struct {
	Username string
	Password string
}

// protectedDestinations are IPv4 prefixes that must never be reached through the
// SOCKS path: loopback (host and control plane), RFC 1918 private space (LAN),
// link-local, shared/CGNAT, "this host", IETF protocol assignments,
// benchmarking, multicast and reserved/broadcast space.
//
// Documentation-only prefixes are filtered too (RFC 5737).
var protectedDestinations = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this host" / current network
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918 private
	netip.MustParsePrefix("100.64.0.0/10"),  // shared / CGNAT (RFC 6598)
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback — host and control plane
	netip.MustParsePrefix("169.254.0.0/16"), // link-local
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918 private
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918 private
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),      // benchmarking (RFC 2544)
	netip.MustParsePrefix("224.0.0.0/4"),        // multicast
	netip.MustParsePrefix("240.0.0.0/4"),        // reserved
	netip.MustParsePrefix("255.255.255.255/32"), // limited broadcast
}

// isProtectedDestination reports whether an IPv4 destination must be dropped
// before SOCKS to protect the host, control plane and LAN. Non-IPv4 addresses
// are always protected (IPv6 is unsupported and dropped).
func isProtectedDestination(ip netip.Addr) bool {
	if !ip.Is4() {
		return true
	}
	for _, p := range protectedDestinations {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

type lookupIPFunc func(context.Context, string, string) ([]netip.Addr, error)

// Bridge is a tun.Device owned by an AmneziaWG device. Inbound peer packets
// (decrypted by AWG and delivered via Write) are processed by an in-process
// gVisor IPv4 stack and relayed, per flow, to a loopback SOCKS5 upstream using
// per-peer credentials resolved through lookup. Established flows are
// cancellable per peer via Revoke and joined on Close.
type Bridge struct {
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	flowWG    sync.WaitGroup // joined relay goroutines
	admitMu   sync.Mutex     // serializes admission with shutdown

	events chan tun.Event
	stack  *stack.Stack
	link   *channel.Endpoint
	mtu    int

	upstream  netip.AddrPort
	lookupFn  func(context.Context, netip.Addr) (Credentials, bool)
	resolveIP lookupIPFunc

	slots chan struct{} // bounded concurrent flows

	peersMu sync.Mutex
	peers   map[netip.Addr]*peerEntry
}

// peerEntry holds the cancellable context for one peer's in-flight flows.
// Cancelling it (via Revoke) terminates every flow derived from it; the entry is
// then removed so a later re-authorized peer binds a fresh context (no lasting
// deny).
type peerEntry struct {
	ctx    context.Context
	cancel context.CancelFunc
}

// Compile-time assertion that Bridge satisfies the amneziawg-go tun.Device
// interface with the pinned module versions.
var _ tun.Device = (*Bridge)(nil)

// New creates a bridge that relays to the loopback SOCKS5 upstream using
// per-peer credentials from lookup. upstream must be an IPv4 loopback address
// with a non-zero port; mtu must be within [576,1500]; lookup must be non-nil and honor cancellation.
//
// The returned bridge is ready to be handed to an AmneziaWG device as its tun.
// It performs no host interface, firewall or routing changes.
func New(upstream netip.AddrPort, mtu int, lookup func(context.Context, netip.Addr) (Credentials, bool)) (*Bridge, error) {
	if !upstream.Addr().Is4() || !upstream.Addr().IsLoopback() || upstream.Port() == 0 {
		return nil, fmt.Errorf("managedbridge: upstream must be IPv4 loopback with non-zero port")
	}
	if mtu < mtuMin || mtu > mtuMax {
		return nil, fmt.Errorf("managedbridge: mtu %d out of range [%d,%d]", mtu, mtuMin, mtuMax)
	}
	if lookup == nil {
		return nil, fmt.Errorf("managedbridge: lookup must be non-nil")
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	b := &Bridge{
		ctx:       ctx,
		cancel:    cancel,
		stack:     s,
		link:      channel.New(channelQSize, uint32(mtu), ""),
		events:    make(chan tun.Event, 1),
		slots:     make(chan struct{}, flowLimit),
		mtu:       mtu,
		upstream:  upstream,
		lookupFn:  lookup,
		resolveIP: net.DefaultResolver.LookupNetIP,
		peers:     make(map[netip.Addr]*peerEntry),
	}
	for _, setup := range []func() tcpip.Error{
		func() tcpip.Error { return s.CreateNIC(bridgeNIC, b.link) },
		func() tcpip.Error { return s.SetPromiscuousMode(bridgeNIC, true) },
		func() tcpip.Error { return s.SetSpoofing(bridgeNIC, true) },
	} {
		if err := setup(); err != nil {
			b.Close()
			return nil, fmt.Errorf("managedbridge: initialize netstack: %s", err)
		}
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: bridgeNIC}})
	tcpFwd := tcp.NewForwarder(s, 0, flowLimit, b.acceptTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, b.acceptUDP)
	b.events <- tun.EventUp
	return b, nil
}

// ---- tun.Device implementation ----

// File returns nil; this is a userspace device with no host file descriptor.
func (b *Bridge) File() *os.File { return nil }

// Events returns the device event channel. Up is signaled once at construction;
// the channel is closed on Close.
func (b *Bridge) Events() <-chan tun.Event { return b.events }

// Name returns a stable device name for diagnostics.
func (b *Bridge) Name() (string, error) { return "managed-awg-bridge", nil }

// MTU returns the configured tunnel MTU.
func (b *Bridge) MTU() (int, error) { return b.mtu, nil }

// BatchSize returns 1: packets are read one at a time from the gVisor channel.
func (b *Bridge) BatchSize() int { return 1 }

// Read returns one packet that gVisor produced on the link (return traffic
// heading back to a peer). It blocks until a packet is available or the bridge
// is closed.
func (b *Bridge) Read(packets [][]byte, sizes []int, offset int) (int, error) {
	pkt := b.link.ReadContext(b.ctx)
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	if view.Size() > len(packets[0])-offset {
		return 0, io.ErrShortBuffer
	}
	sizes[0] = copy(packets[0][offset:], view.AsSlice())
	return 1, nil
}

// Write injects peer packets (decrypted by AWG) into the gVisor stack. Non-IPv4
// frames (including IPv6) and empty frames are dropped: IPv6 is unsupported.
func (b *Bridge) Write(packets [][]byte, offset int) (int, error) {
	if b.ctx.Err() != nil {
		return 0, os.ErrClosed
	}
	for _, p := range packets {
		data := p[offset:]
		if len(data) == 0 || data[0]>>4 != 4 {
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
		b.link.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
	}
	return len(packets), nil
}

// Close performs a deterministic shutdown: it cancels the root context (which
// cancels every per-peer and per-flow context, closing all relay sockets),
// tears down the gVisor stack and link, and blocks until every in-flight relay
// goroutine has exited. Close is idempotent.
func (b *Bridge) Close() error {
	b.closeOnce.Do(func() {
		b.admitMu.Lock()
		b.cancel() // no subsequent flow admission may increment flowWG
		b.admitMu.Unlock()
		b.stack.Close()
		b.link.Close()
		close(b.events)
		b.flowWG.Wait() // join in-flight relay goroutines
	})
	return nil
}

// Revoke terminates every established flow for addr and tears down the current
// per-peer context for addr so it cannot be reused.
//
// Established flows are cancelled through their per-peer context. New flows that
// arrive afterwards bind a fresh per-peer context and are gated by lookup: the
// integration is expected to remove the AWG peer first (so no packets arrive)
// and to make the authorizer fail on the DB (so lookup returns false), which is
// what stops new flows for that operation. Because Revoke carries no persistent
// deny state — it only cancels and removes the entry — a peer that is later
// re-authorized and re-added to AWG binds a fresh context and works again.
func (b *Bridge) Revoke(addr netip.Addr) {
	b.peersMu.Lock()
	defer b.peersMu.Unlock()
	if e, ok := b.peers[addr]; ok {
		e.cancel()
		delete(b.peers, addr)
	}
}

// bindPeer returns the per-peer context entry for addr, creating a fresh one
// (derived from the bridge root context) if none exists. Cheap, no I/O: safe to
// call from a per-flow goroutine.
func (b *Bridge) bindPeer(addr netip.Addr) *peerEntry {
	b.peersMu.Lock()
	defer b.peersMu.Unlock()
	if e, ok := b.peers[addr]; ok {
		return e
	}
	ctx, cancel := context.WithCancel(b.ctx)
	e := &peerEntry{ctx: ctx, cancel: cancel}
	b.peers[addr] = e
	return e
}

// releaseSlot returns one flow slot to the pool. Safe to call when no slot was
// acquired only if paired with an acquisition; callers guard accordingly.
func (b *Bridge) releaseSlot() {
	select {
	case <-b.slots:
	default:
	}
}
