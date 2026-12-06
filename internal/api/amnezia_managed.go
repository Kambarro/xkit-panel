package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/amnezia"
	"github.com/kambarro/xkit-panel/internal/amnezia/managedbridge"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

const managedAWGTimeout = 12 * time.Second

var managedLoopback = netip.MustParseAddr("127.0.0.1")

type managedAWG struct {
	bridge   *managedbridge.Bridge
	upstream netip.AddrPort
	password string // process-local only, not client or peer credentials
	accounts [32]byte
}

func managedAWGPeerSet(peers []store.AWGPeer, subnet netip.Prefix) ([]amnezia.Peer, []string, error) {
	var wire []amnezia.Peer
	users := []string{}
	seenIP := make(map[netip.Addr]bool)
	seenKey := make(map[string]bool)
	for _, peer := range peers {
		if !peer.Enabled {
			continue
		}
		addr, err := netip.ParsePrefix(peer.Address)
		key, keyErr := base64.StdEncoding.DecodeString(peer.PublicKey)
		psk, pskErr := base64.StdEncoding.DecodeString(peer.PresharedKey)
		canonical := base64.StdEncoding.EncodeToString(key)
		if keyErr != nil || len(key) != 32 || (peer.PresharedKey != "" && (pskErr != nil || len(psk) != 32)) || err != nil || addr.Bits() != 32 || !addr.Addr().Is4() || !subnet.Contains(addr.Addr()) || seenIP[addr.Addr()] || peer.PublicKey == "" || seenKey[canonical] || len(peer.Email) == 0 || len(peer.Email) > 255 || strings.ContainsRune(peer.Email, 0) {
			return nil, nil, fmt.Errorf("managed AWG: invalid or duplicate peer identity")
		}
		seenIP[addr.Addr()], seenKey[canonical] = true, true
		wire = append(wire, amnezia.Peer{PublicKey: peer.PublicKey, PresharedKey: peer.PresharedKey, Address: peer.Address})
		users = append(users, peer.Email)
	}
	slices.Sort(users)
	return wire, users, nil
}

// restoreManagedAWGInboundLocked is the single owner of the ephemeral SOCKS inbound.
// A password / account snapshot is never written to disk. A successful routing
// sync and deny probe are prerequisites for opening the socket.
func (s *Server) restoreManagedAWGInboundLocked(ctx context.Context, m *managedAWG, users []string) error {
	if s.xray == nil || s.ctrl == nil || m == nil {
		return fmt.Errorf("managed AWG requires Xray control and routing")
	}
	accounts := make([]map[string]string, 0, len(users))
	for _, user := range users {
		accounts = append(accounts, map[string]string{"user": user, "pass": m.password})
	}
	// The SOCKS parser requires at least one account. The empty peer set can
	// listen with this private, unreachable account (no authenticated AWG peer maps to it).
	if len(accounts) == 0 {
		accounts = append(accounts, map[string]string{"user": "!xkit-no-active-peers!", "pass": m.password})
	}
	fingerprint := sha256.Sum256([]byte(strings.Join(users, "\x00")))
	exists, err := s.xray.HasInboundTag(ctx, xray.ManagedAWGInboundTag)
	if err != nil {
		return err
	}
	if exists && m.accounts == fingerprint {
		return nil
	}
	if exists {
		if err := s.xray.RemoveInbound(ctx, xray.ManagedAWGInboundTag); err != nil {
			return fmt.Errorf("replace managed AWG inbound: %w", err)
		}
	}
	if err := s.ctrl.SyncRulesChecked(ctx); err != nil {
		return fmt.Errorf("install managed AWG policy: %w", err)
	}
	probe, err := s.xray.TestRoute(ctx, xray.ManagedAWGInboundTag, "")
	if err != nil || probe.GetOutboundTag() != "blackhole" {
		return fmt.Errorf("managed AWG deny not active")
	}
	cfg, err := json.Marshal(map[string]any{
		"tag": xray.ManagedAWGInboundTag, "listen": m.upstream.Addr().String(), "port": m.upstream.Port(), "protocol": "socks",
		"settings": map[string]any{"auth": "password", "accounts": accounts, "udp": true, "ip": m.upstream.Addr().String()},
	})
	if err != nil {
		return err
	}
	if err := s.xray.AddInbound(ctx, string(cfg)); err != nil {
		// Avoid propagating a serialized Xray config (including the password).
		return fmt.Errorf("could not start managed AWG loopback inbound")
	}
	m.accounts = fingerprint
	return nil
}

func (s *Server) startManagedAWGLocked(ctx context.Context, srv *amnezia.Server, cfg store.AWGServer, params amnezia.AWGParams, peers []store.AWGPeer) (*managedAWG, error) {
	subnet, err := netip.ParsePrefix(cfg.Subnet)
	if err != nil || !subnet.Addr().Is4() {
		return nil, fmt.Errorf("managed AWG requires an IPv4 subnet")
	}
	wire, users, err := managedAWGPeerSet(peers, subnet)
	if err != nil {
		return nil, err
	}
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(managedLoopback, 0)))
	if err != nil {
		return nil, fmt.Errorf("managed AWG: reserve loopback port: %w", err)
	}
	m := &managedAWG{password: rand.Text(), upstream: ln.Addr().(*net.TCPAddr).AddrPort()}
	_ = ln.Close()
	if err := s.restoreManagedAWGInboundLocked(ctx, m, users); err != nil {
		s.stopManagedAWGInbound()
		return nil, err
	}
	b, err := managedbridge.New(m.upstream, params.MTU, func(flowCtx context.Context, addr netip.Addr) (managedbridge.Credentials, bool) {
		qctx, cancel := context.WithTimeout(flowCtx, time.Second)
		defer cancel()
		user, err := s.store.ManagedAWGUser(qctx, netip.PrefixFrom(addr, 32).String())
		return managedbridge.Credentials{Username: user, Password: m.password}, err == nil
	})
	if err != nil {
		s.stopManagedAWGInbound()
		return nil, err
	}
	if err := srv.StartUserspace(b, wire); err != nil {
		s.stopManagedAWGInbound()
		return nil, err
	}
	if err := amnezia.OpenFirewallPort(cfg.Port); err != nil {
		srv.Stop()
		s.stopManagedAWGInbound()
		return nil, err
	}
	m.bridge = b
	return m, nil
}

func (s *Server) stopManagedAWGInbound() {
	if s.xray == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	exists, err := s.xray.HasInboundTag(ctx, xray.ManagedAWGInboundTag)
	if err == nil && exists {
		err = s.xray.RemoveInbound(ctx, xray.ManagedAWGInboundTag)
	}
	if err != nil {
		_ = s.store.AddEvent("amnezia", "warn", "не удалось убрать локальный AWG-вход; AWG остановлен", "{}")
	}
}

func (s *Server) reconcileManagedAWG(ctx context.Context) {
	s.awgMu.Lock()
	defer s.awgMu.Unlock()
	m := s.awgMu.managed
	if m == nil {
		return
	}
	cfg, err := s.store.GetAWGServer()
	if err != nil || !cfg.Enabled || !cfg.Managed {
		return
	}
	peers, err := s.store.AllAWGPeers()
	if err != nil {
		return
	}
	subnet, err := netip.ParsePrefix(cfg.Subnet)
	if err != nil {
		return
	}
	_, users, err := managedAWGPeerSet(peers, subnet)
	if err == nil {
		ctx, cancel := context.WithTimeout(ctx, managedAWGTimeout)
		defer cancel()
		err = s.restoreManagedAWGInboundLocked(ctx, m, users)
	}
	if err != nil {
		_ = s.store.AddEvent("amnezia", "warn", "управляемый AWG: "+err.Error(), "{}")
	}
}
