package api

import (
	"context"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func (s *Server) testTunnel(w http.ResponseWriter, r *http.Request) { s.nodesAPI().Check(w, r) }

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// Use only the test operation: never discover, promote or install a route.
func (s *Server) checkNodeRoute(ctx context.Context, n store.Node, ip string) (time.Duration, bool) {
	if n.Tunnel == "awg" {
		cascadesMu.Lock()
		c := cascades[n.ID]
		cascadesMu.Unlock()
		if c == nil || !c.pathMu.TryLock() {
			return 0, false
		}
		defer c.pathMu.Unlock()
		c.mu.Lock()
		active := c.running && c.nodePort == n.Port && c.client != nil && c.client.Running()
		c.mu.Unlock()
		if !active {
			return 0, false
		}
		elapsed, err := c.pathTarget.probe(ctx, c.client)
		cascadesMu.Lock()
		defer cascadesMu.Unlock()
		return elapsed, err == nil && cascades[n.ID] == c
	}
	if loaded, found := s.nodePaths.Load(n.ID); found {
		slot := loaded.(*pathSlot)
		if !slot.mu.TryLock() {
			return 0, false
		}
		if slot.active == "ipv4" || slot.active == "ipv6" {
			ip = slot.endpoint
		}
		slot.mu.Unlock()
	}
	// Legacy tunnels have their own endpoint and DNS. SSH failure must not
	// suppress their test, nor should an SSH address replace that endpoint.
	if s.cascadeChecks != nil {
		pref, err := s.preference(n.ID)
		if err != nil {
			return 0, false
		}
		if pref.Mode == "legacy" {
			d, _, err := s.probeLegacy(ctx, n, 0)
			return d, err == nil
		}
	}
	if ip == "" {
		return 0, false
	}
	if canonicalTransport(n.Tunnel) == tunnel.GRPCTLS {
		ob, err := s.snapshotPathOutbound(n.ID, ip)
		if err != nil {
			return 0, false
		}
		d, err := nodesapi.CheckGRPCOutbound(ctx, ob, n.Port)
		return d, err == nil
	}
	ob, d, err := s.pathOperations().test(ctx, n, ip)
	if err != nil {
		return 0, false
	}
	// A stale outbound for another transport or port is not a successful check.
	ob = tunnel.FlatOutbound(ob)
	return d, matchesTransport(ob, n)
}

func matchesTransport(ob map[string]any, n store.Node) bool {
	switch canonicalTransport(n.Tunnel) {
	case tunnel.TCPReality, tunnel.WSTLS, tunnel.GRPCTLS, tunnel.XHTTPReality, tunnel.Hysteria2:
	default:
		return false
	}
	stream, _ := ob["streamSettings"].(map[string]any)
	dst, _ := ob["settings"].(map[string]any)
	network, protocol := "hysteria", "hysteria"
	if tr := canonicalTransport(n.Tunnel); tr != tunnel.Hysteria2 {
		network, _, _ = strings.Cut(string(tr), "-")
		protocol = "vless"
	}
	return ob["protocol"] == protocol && stream["network"] == network && (dst["port"] == n.Port || dst["port"] == float64(n.Port))
}
