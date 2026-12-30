package api

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/xray"
	"github.com/xtls/xray-core/core"
)

type dnsMasterProof struct {
	socks   map[string]int
	routing bool
}

func (s *Server) canResumeDNSCascade(id string, port int) bool {
	cascadesMu.Lock()
	active := cascades[id] != nil
	cascadesMu.Unlock()
	var saved int
	return !active && s.store.DB().QueryRow(`SELECT port FROM awg_cascades WHERE node_id=? AND enabled=1`, id).Scan(&saved) == nil && saved == port
}

// After a panel restart the old SOCKS socket is gone. While DNS recovery
// still needs the exact file, reclaim only its proven loopback endpoint.
func (s *Server) masterSOCKSListener(id string) (net.Listener, bool, error) {
	pending, err := s.store.PendingExitDNS("")
	if err != nil {
		return nil, false, errXrayDNSBusy
	}
	if !pending {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		return ln, false, err
	}
	d, err := s.store.ReadExitDNSDecision("")
	if err != nil || s.xray == nil {
		return nil, false, errXrayDNSBusy
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	raw, err := probeMasterSnapshot(ctx)
	if err != nil {
		return nil, false, errXrayDNSBusy
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	if digest != d.Old && digest != d.Candidate {
		return nil, false, errXrayDNSBusy
	}
	ob, err := tunnel.ReadMasterOutbound(raw, id)
	if err != nil || len(ob) != 3 || ob["protocol"] != "socks" {
		return nil, false, errXrayDNSBusy
	}
	if ok, err := s.xray.CascadeMatches(ctx, id, ob, false); err != nil || !ok {
		return nil, false, errXrayDNSBusy
	}
	settings, _ := ob["settings"].(map[string]any)
	port, _ := settings["port"].(float64)
	if port < 1024 || port != float64(int(port)) {
		return nil, false, errXrayDNSBusy
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", int(port)))
	return ln, true, err
}

// The managed listener is hot-only. A deny rule alone neither restores
// accounts after restart nor proves that the bridge owns this handler.
func (s *Server) dnsManagedReady(ctx context.Context) bool {
	exists, err := s.xray.HasInboundTag(ctx, xray.ManagedAWGInboundTag)
	if err != nil {
		return false
	}
	var handler *core.InboundHandlerConfig
	if exists {
		check, err := xray.Dial(s.xray.Addr())
		if err != nil {
			return false
		}
		defer check.Close()
		handler = firstLiveInbounds(ctx, check.Handler)[xray.ManagedAWGInboundTag]
	}
	if !s.awgMu.TryLock() {
		return false
	}
	defer s.awgMu.Unlock()
	cfg, err := s.store.GetAWGServer()
	if err != nil {
		return false
	}
	m, srv := s.awgMu.managed, s.awgMu.srv
	if !cfg.Enabled || !cfg.Managed {
		return !exists && m == nil
	}
	if handler == nil || m == nil || m.bridge == nil || srv == nil || !srv.Running() || srv.PubKey() != cfg.PublicKey || srv.Port() != cfg.Port {
		return false
	}
	peers, err := s.store.AllAWGPeers()
	if err != nil {
		return false
	}
	subnet, err := netip.ParsePrefix(cfg.Subnet)
	if err != nil {
		return false
	}
	_, users, err := managedAWGPeerSet(peers, subnet)
	if err != nil {
		return false
	}
	want := xray.ManagedAWGSOCKSInbound(m.upstream, m.password, users)
	return xray.InboundMatches(handler, marshalJSONLogged(want))
}

// A cascade can be active over a saved fallback transport. Its public AWG
// port is not the ephemeral SOCKS listener used by the master outbound.
func (s *Server) dnsMasterSOCKS(ctx context.Context) (map[string]int, bool) {
	rows, err := s.store.DB().QueryContext(ctx, `SELECT node_id FROM awg_cascades WHERE enabled=1`)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	ports := map[string]int{}
	for rows.Next() {
		var id string
		if rows.Scan(&id) != nil {
			return nil, false
		}
		ports[id] = 0
	}
	if rows.Err() != nil {
		return nil, false
	}
	cascadesMu.Lock()
	defer cascadesMu.Unlock()
	for id := range ports {
		c := cascades[id]
		if c == nil || c.nodeID != id || c.socksPort <= 0 {
			return nil, false
		}
		ports[id] = c.socksPort
	}
	return ports, true
}

func (s *Server) dnsCascadesReady(ctx context.Context) bool {
	ports, ok := s.dnsMasterSOCKS(ctx)
	for id, port := range ports {
		if !s.dnsProveSOCKS(ctx, id, port) {
			return false
		}
	}
	return ok
}

func (s *Server) dnsProveSOCKS(ctx context.Context, id string, port int) bool {
	if s.cascadeChecks == nil {
		return false
	}
	c, err := lockAWGDNS(id)
	if err != nil {
		return false
	}
	defer c.pathMu.Unlock()
	if c.socksLn == nil || c.socksPort != port || !s.matchesAWGDNS(ctx, c) {
		return false
	}
	addr, ok := c.socksLn.Addr().(*net.TCPAddr)
	if !ok || addr.IP.String() != "127.0.0.1" || addr.Port != port {
		return false
	}
	// This verifies the actual Xray handler before and after authenticated
	// HTTPS through the peer, without publishing an observation to health.
	check, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	d, err := s.probeLockedAWG(check, c, 0)
	return err == nil && d > 0 && s.matchesAWGDNS(check, c)
}
