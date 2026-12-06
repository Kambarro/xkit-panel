package managedbridge

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/kambarro/xkit-panel/internal/xray"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/socks"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// route is the synchronous gating boundary executed on the gVisor transport
// path, which runs on AWG's device receive goroutine. It performs ONLY cheap
// work — IPv4 validation, destination deny-list, and slot acquisition — and never
// calls lookup (which may hit SQLite). Credential resolution and SOCKS relay are
// deferred to the per-flow goroutine spawned by acceptTCP / acceptUDP.
//
// In a transport endpoint id for an inbound peer packet, RemoteAddress is the
// peer (source) and LocalAddress is the destination the peer wants to reach.
func (b *Bridge) route(id stack.TransportEndpointID) (src, dst netip.AddrPort, ok bool) {
	srcAddr, srcOk := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	dstAddr, dstOk := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	if !srcOk || !srcAddr.Is4() || !dstOk || !dstAddr.Is4() {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
	if isProtectedDestination(dstAddr) {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
	// Honor shutdown deterministically. A concurrent Close racing past this
	// check is harmless: the per-flow context derives from b.ctx, so any flow
	// spawned in that window self-cancels before relaying.
	if b.ctx.Err() != nil {
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
	select {
	case b.slots <- struct{}{}:
		return netip.AddrPortFrom(srcAddr, id.RemotePort), netip.AddrPortFrom(dstAddr, id.LocalPort), true
	default:
		// Overload: drop rather than queue, bounding resource use.
		return netip.AddrPort{}, netip.AddrPort{}, false
	}
}

// acceptTCP handles a SYN from a peer. It validates and slot-acquires
// synchronously, creates the endpoint, then relays in a goroutine so the
// receive path is never blocked by a stream's lifetime.
func (b *Bridge) acceptTCP(r *tcp.ForwarderRequest) {
	src, dst, ok := b.route(r.ID())
	if !ok {
		r.Complete(true) // reject with RST
		return
	}
	var queue waiter.Queue
	ep, err := r.CreateEndpoint(&queue)
	r.Complete(err != nil)
	if err != nil {
		b.releaseSlot()
		return
	}
	b.startFlow(ep.Close, func() { b.serveTCP(gonet.NewTCPConn(&queue, ep), src, dst) })
}

// acceptUDP handles the first datagram of a new UDP flow. It validates and
// slot-acquires synchronously and creates the endpoint while it still owns the
// packet, then relays in a goroutine. The direct udp.NewForwarderRequest is used
// (not udp.NewForwarder, which clones every packet); subsequent datagrams for
// the same flow are delivered straight to the created endpoint.
func (b *Bridge) acceptUDP(id stack.TransportEndpointID, packet *stack.PacketBuffer) bool {
	src, dst, ok := b.route(id)
	if !ok {
		return true // drop, keep the stack moving
	}
	var queue waiter.Queue
	ep, err := udp.NewForwarderRequest(b.stack, id, packet).CreateEndpoint(&queue)
	if err != nil {
		b.releaseSlot()
		return true
	}
	b.startFlow(ep.Close, func() { b.serveUDP(gonet.NewUDPConn(&queue, ep), src, dst) })
	return true
}

func (b *Bridge) startFlow(closeEndpoint func(), serve func()) {
	b.admitMu.Lock()
	if b.ctx.Err() != nil {
		b.admitMu.Unlock()
		closeEndpoint()
		b.releaseSlot()
		return
	}
	b.flowWG.Add(1)
	b.admitMu.Unlock()
	go func() { defer b.flowWG.Done(); defer b.releaseSlot(); serve() }()
}

// serveTCP resolves credentials, opens the SOCKS5 CONNECT relay to dst, and
// shuttles bytes with idle deadlines and half-close semantics until either side
// EOFs, goes idle, or the flow context is cancelled (Revoke / Close).
func (b *Bridge) serveTCP(client *gonet.TCPConn, src, dst netip.AddrPort) {
	defer client.Close()

	// Bind the per-peer context before the lookup so a concurrent Revoke (which
	// cancels the peer context) propagates into this flow. The deadline caps the
	// flow lifetime as a leak safety net on top of per-read idle deadlines.
	entry := b.bindPeer(src.Addr())
	ctx, cancel := context.WithDeadline(entry.ctx, time.Now().Add(maxFlowLifetime))
	defer cancel()
	stopClient := context.AfterFunc(ctx, func() { client.Close() })
	defer stopClient()

	creds, ok := b.resolveCredentials(ctx, src.Addr())
	if !ok {
		return
	}
	buffered := bufio.NewReaderSize(client, maxTLSRecord)
	_ = client.SetReadDeadline(time.Now().Add(sniffTimeout))
	verified := b.verifiedTLSName(ctx, buffered, dst.Addr())
	_ = client.SetReadDeadline(time.Time{})
	up, _, err := b.openSOCKS(ctx, creds, protocol.RequestCommandTCP, dst, verified)
	if err != nil {
		return
	}
	defer up.Close()
	stopUp := context.AfterFunc(ctx, func() { up.Close() })
	defer stopUp()
	if ctx.Err() != nil {
		return
	}

	b.relayTCP(client, buffered, up)
}

// serveUDP resolves credentials, opens a SOCKS5 UDP ASSOCIATE, and relays
// datagrams preserving boundaries, validating the negotiated relay bind is
// loopback and that every return datagram's source matches the requested
// destination. Idle deadlines reap the association; ctx cancellation (Revoke /
// Close) tears it down.
func (b *Bridge) serveUDP(client *gonet.UDPConn, src, dst netip.AddrPort) {
	defer client.Close()

	entry := b.bindPeer(src.Addr())
	ctx, cancel := context.WithDeadline(entry.ctx, time.Now().Add(maxFlowLifetime))
	defer cancel()
	stopClient := context.AfterFunc(ctx, func() { client.Close() })
	defer stopClient()

	creds, ok := b.resolveCredentials(ctx, src.Addr())
	if !ok {
		return
	}
	first := make([]byte, b.mtu+1)
	var n int
	var err error
	for {
		_ = client.SetReadDeadline(time.Now().Add(idleTimeout))
		n, err = client.Read(first)
		if err != nil {
			return
		}
		if n <= b.mtu {
			break
		}
	}
	first = first[:n]
	initial, verified := b.collectQUICName(ctx, client, first, dst.Addr())
	ctrl, resp, err := b.openSOCKS(ctx, creds, protocol.RequestCommandUDP, dst, verified)
	if err != nil {
		return
	}
	defer ctrl.Close()
	stopCtrl := context.AfterFunc(ctx, func() { ctrl.Close() })
	defer stopCtrl()
	if ctx.Err() != nil {
		return
	}
	// The UDP ASSOCIATE relay bind must be IPv4 loopback; we dial only it and
	// never the real destination.
	if !resp.Address.Family().IsIPv4() || !resp.Address.IP().IsLoopback() || resp.Port == 0 {
		return
	}
	var local *net.UDPAddr
	if verified {
		local = &net.UDPAddr{IP: xray.ManagedAWGVerifiedSource.AsSlice()}
	}
	relay, err := net.DialUDP("udp4", local, &net.UDPAddr{IP: resp.Address.IP(), Port: int(resp.Port)})
	if err != nil {
		return
	}
	defer relay.Close()
	stopRelay := context.AfterFunc(ctx, func() { relay.Close() })
	defer stopRelay()

	// The TCP control connection holds the association open. When it closes
	// (peer idle, ctx cancel, upstream teardown) drain it and tear down.
	ctrlDone := make(chan struct{})
	go func() {
		defer close(ctrlDone)
		io.Copy(io.Discard, ctrl)
		relay.Close()
		client.Close()
	}()

	// client -> relay: frame each datagram as a SOCKS UDP request.
	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		b.writeUDP(client, relay, dst, initial)
		relay.Close()
	}()

	// relay -> client: decode, validate source and size, emit.
	b.readUDP(client, relay, dst)
	ctrl.Close()
	client.Close()
	<-ctrlDone
	<-writeDone
}

// Credential lookup runs on the flow goroutine, never on a packet-injection callback.
func (b *Bridge) resolveCredentials(ctx context.Context, addr netip.Addr) (Credentials, bool) {
	if ctx.Err() != nil {
		return Credentials{}, false
	}
	c, ok := b.lookupFn(ctx, addr)
	if !ok || ctx.Err() != nil || len(c.Username) == 0 || len(c.Username) > credMaxLen || len(c.Password) == 0 || len(c.Password) > credMaxLen {
		return Credentials{}, false
	}
	return c, true
}

// openSOCKS dials the loopback upstream and performs the SOCKS5 handshake
// (method negotiation + CONNECT or UDP ASSOCIATE) with the per-peer credentials.
// The dial is bound to the flow context; a handshake deadline is enforced. The
// returned connection's deadline is cleared so the caller manages idle deadlines.
func (b *Bridge) openSOCKS(ctx context.Context, creds Credentials, cmd protocol.RequestCommand, dst netip.AddrPort, verified bool) (net.Conn, *protocol.RequestHeader, error) {
	d := net.Dialer{Timeout: handshakeTimeout}
	if verified {
		d.LocalAddr = &net.TCPAddr{IP: xray.ManagedAWGVerifiedSource.AsSlice()}
	}

	c, err := d.DialContext(ctx, "tcp4", b.upstream.String())
	if err != nil {
		return nil, nil, err
	}
	deadline := time.Now().Add(handshakeTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()

	req := &protocol.RequestHeader{
		Command: cmd,
		Address: xnet.IPAddress(dst.Addr().AsSlice()),
		Port:    xnet.Port(dst.Port()),
		User: &protocol.MemoryUser{
			Account: &socks.Account{Username: creds.Username, Password: creds.Password},
		},
	}
	resp, err := socks.ClientHandshake(req, c, c)
	if err != nil {
		c.Close()
		return nil, nil, err
	}
	_ = c.SetDeadline(time.Time{}) // relay owns idle deadlines now
	return c, resp, nil
}

// relayTCP shuttles bytes bidirectionally with per-direction idle deadlines and
// TCP half-close: when one direction EOFs, its peer write side is closed so the
// remote learns no more data is coming, while the other direction may still
// drain. The flow context (via AfterFunc in serveTCP) force-closes both sides on
// Revoke / Close.
func (b *Bridge) relayTCP(client *gonet.TCPConn, buffered io.Reader, up net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyConn(up, client, buffered, idleTimeout)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	copyConn(client, up, up, idleTimeout)
	_ = client.CloseWrite()
	<-done
}

// copyConn copies src to dst, resetting a per-read idle deadline on each read so
// active connections survive while idle ones are reaped. It returns on any error
// (including idle timeout).
func copyConn(dst, src net.Conn, reader io.Reader, idle time.Duration) {
	buf := make([]byte, 32*1024)
	for {
		_ = src.SetReadDeadline(time.Now().Add(idle))
		n, err := reader.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// writeUDP reads datagrams from the peer and frames each as a SOCKS UDP request
// to the loopback relay. Datagrams larger than the MTU are dropped (not
// fragmented) to preserve boundaries and bound resource use.
func (b *Bridge) writeUDP(client *gonet.UDPConn, relay net.Conn, dst netip.AddrPort, initial [][]byte) {
	data := make([]byte, b.mtu+1)
	req := &protocol.RequestHeader{
		Address: xnet.IPAddress(dst.Addr().AsSlice()),
		Port:    xnet.Port(dst.Port()),
	}
	write := func(payload []byte) error {
		packet, err := socks.EncodeUDPPacket(req, payload)
		if err != nil {
			return err
		}
		defer packet.Release()
		_, err = relay.Write(packet.Bytes())
		return err
	}
	for _, packet := range initial {
		if err := write(packet); err != nil {
			return
		}
	}
	for {
		_ = client.SetReadDeadline(time.Now().Add(idleTimeout))
		n, err := client.Read(data)
		if err != nil {
			return
		}
		if n <= b.mtu {
			if err := write(data[:n]); err != nil {
				return
			}
		}
	}
}

// readUDP reads SOCKS UDP replies from the loopback relay, decodes them, and
// validates that each reply's source matches the requested destination (dropping
// spoofed or misdelivered replies) and that its size fits the MTU before writing
// it back to the peer as a plain datagram.
func (b *Bridge) readUDP(client *gonet.UDPConn, relay net.Conn, dst netip.AddrPort) {
	packet := buf.New()
	defer packet.Release()
	for {
		packet.Clear()
		_ = relay.SetReadDeadline(time.Now().Add(idleTimeout))
		if _, err := packet.ReadFrom(relay); err != nil {
			return
		}
		resp, err := socks.DecodeUDPPacket(packet)
		if err != nil || !resp.Address.Family().IsIPv4() || int(packet.Len()) > b.mtu {
			continue
		}
		ip, ok := netip.AddrFromSlice(resp.Address.IP().To4())
		if !ok || netip.AddrPortFrom(ip, uint16(resp.Port)) != dst {
			continue
		}
		if _, err := client.Write(packet.Bytes()); err != nil {
			return
		}
	}
}
