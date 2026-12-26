package api

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/util"
	"github.com/kambarro/xkit-panel/internal/xray"
	"golang.org/x/net/proxy"
)

var errHealthUnknown = nodesapi.ErrProbeUnavailable
var errHealthFailed = errors.New("нет подтверждённого HTTPS-ответа через туннель")
var errVerifiedFailure = fmt.Errorf("маршрут проверен повторно: %w", errHealthFailed)

// Keep one total budget and one result. In particular a timeout on the first
// provider cannot exhaust the second provider's share. Never average in a timeout.
func probeTargets(ctx context.Context, first int, check func(context.Context, int) (time.Duration, error)) (time.Duration, error) {
	deadline, bounded := ctx.Deadline()
	if !bounded || ctx.Err() != nil {
		return 0, errHealthUnknown
	}
	for i := range 2 {
		if ctx.Err() != nil {
			return 0, errHealthUnknown
		}
		budget := time.Until(deadline) / time.Duration(2-i)
		if budget <= 0 {
			return 0, errHealthUnknown
		}
		attempt, stop := context.WithTimeout(ctx, budget)
		d, err := check(attempt, (first+i)%2)
		end, _ := attempt.Deadline()
		within := attempt.Err() == nil && time.Now().Before(end)
		stop()
		if errors.Is(err, errHealthUnknown) || errors.Is(ctx.Err(), context.Canceled) {
			return 0, errHealthUnknown
		}
		if err == nil {
			if !within || d <= 0 || d >= budget {
				return 0, errHealthUnknown
			}
			return d, nil
		}
	}
	return 0, errHealthFailed
}

// Read the actual legacy endpoint, not the administration host. The strict
// outbound parser rejects chains, duplicate tags and implicit direct routes.
func cascadeOutbound(raw []byte, n store.Node) (map[string]any, error) {
	ob, err := tunnel.ReadMasterOutbound(raw, n.ID)
	if err != nil || !matchesTransport(ob, n) {
		return nil, errHealthUnknown
	}
	return ob, nil
}

// The production adapters only receive a bounded context and one validated
// outbound. Tests can replace them without changing system DNS or networking.
type cascadeChecks struct {
	snapshot func(context.Context) ([]byte, error)
	matches  func(context.Context, string, map[string]any, bool) (bool, error)
	check    func(context.Context, map[string]any, int, int, bool) (time.Duration, error)
	https    func(context.Context, int, func(context.Context, string) (net.Conn, error)) (time.Duration, error)
}

var errPathBusy = errors.New("cascade path busy")

func probeMasterSnapshot(ctx context.Context) ([]byte, error) {
	if !balancer.LockProbeConfig(ctx) {
		return nil, xray.ErrRulesBusy
	}
	defer balancer.UnlockMasterConfig()
	return os.ReadFile(masterConfigPath)
}

func (h *cascadeChecks) running(ctx context.Context, id string, ob map[string]any, dynamic bool) error {
	match, err := h.matches(ctx, id, ob, dynamic)
	if err != nil {
		return errors.Join(errHealthUnknown, err)
	}
	deadline, bounded := ctx.Deadline()
	if ctx.Err() != nil || bounded && !time.Now().Before(deadline) {
		return errHealthUnknown
	}
	if !match {
		return errHealthFailed
	}
	return nil
}

func (h *cascadeChecks) outbound(ctx context.Context, n store.Node, ob map[string]any, first int) (time.Duration, error) {
	if !matchesTransport(ob, n) {
		return 0, errHealthUnknown
	}
	return probeTargets(ctx, first, func(attempt context.Context, target int) (time.Duration, error) {
		fresh := target != first || n.Health != "alive"
		return h.check(attempt, ob, n.Port, target, fresh)
	})
}

func (h *cascadeChecks) probeRunning(ctx context.Context, id string, ob map[string]any, probe func(context.Context) (time.Duration, error)) (time.Duration, error) {
	deadline, bounded := ctx.Deadline()
	if !bounded || ctx.Err() != nil || !time.Now().Before(deadline) {
		return 0, errHealthUnknown
	}
	// Leave 5% for verifying the same outbound even after two network timeouts.
	reserve := time.Until(deadline) / 20
	if err := h.running(ctx, id, ob, false); err != nil {
		return 0, err
	}
	network, cancel := context.WithDeadline(ctx, deadline.Add(-reserve))
	d, err := probe(network)
	cancel()
	if errors.Is(err, errHealthUnknown) {
		return 0, err
	}
	if ctx.Err() != nil || !time.Now().Before(deadline) {
		return 0, errHealthUnknown
	}
	if verify := h.running(ctx, id, ob, false); verify != nil {
		if errors.Is(verify, errHealthFailed) {
			return 0, errors.Join(errHealthUnknown, xray.ErrCascadeChanged)
		}
		return 0, verify
	}
	if err == errHealthFailed {
		return 0, errVerifiedFailure
	}
	return d, err
}

func (s *Server) probeLegacy(ctx context.Context, n store.Node, first int) (time.Duration, map[string]any, error) {
	h := s.cascadeChecks
	if h == nil {
		return 0, nil, errHealthUnknown
	}
	if n.Tunnel == "awg" {
		d, err := s.probeActiveAWG(ctx, n.ID, first)
		return d, nil, err
	}
	raw, err := h.snapshot(ctx)
	if err != nil {
		return 0, nil, errors.Join(errHealthUnknown, err)
	}
	ob, err := cascadeOutbound(raw, n)
	if err != nil {
		return 0, nil, err
	}
	d, err := h.probeRunning(ctx, n.ID, ob, func(network context.Context) (time.Duration, error) { return h.outbound(network, n, ob, first) })
	return d, ob, err
}

// AWG's public port can differ from the stored fallback Xray port. Bind the
// proof to the live peer and the loopback SOCKS handler selected by Xray.
func (s *Server) probeActiveAWG(ctx context.Context, id string, first int) (time.Duration, error) {
	cascadesMu.Lock()
	c := cascades[id]
	cascadesMu.Unlock()
	if c == nil {
		return 0, errHealthFailed
	}
	if !util.LockProbe(ctx, &c.pathMu) {
		return 0, errors.Join(errHealthUnknown, errPathBusy)
	}
	defer c.pathMu.Unlock()
	return s.probeLockedAWG(ctx, c, first)
}
func (s *Server) probeLockedAWG(ctx context.Context, c *awgCascade, first int) (time.Duration, error) {
	c.mu.Lock()
	client, port, local, running := c.client, c.nodePort, c.socksPort, c.running
	c.mu.Unlock()
	if !running || client == nil || !client.Running() {
		return 0, errHealthFailed
	}
	var saved int
	if e := s.store.DB().QueryRowContext(ctx, `SELECT port FROM awg_cascades WHERE node_id=? AND enabled=1`, c.nodeID).Scan(&saved); e != nil || saved != port {
		return 0, errHealthUnknown
	}
	h := s.cascadeChecks
	ob := map[string]any{"protocol": "socks", "settings": map[string]any{"address": "127.0.0.1", "port": local}}
	// Send the hostname in CONNECT: only the AWG netstack may resolve it.
	socks, err := proxy.SOCKS5("tcp", fmt.Sprintf("127.0.0.1:%d", local), nil, nil)
	dialer, ok := socks.(proxy.ContextDialer)
	if err != nil || !ok {
		return 0, errHealthUnknown
	}
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", addr)
	}
	d, err := h.probeRunning(ctx, c.nodeID, ob, func(network context.Context) (time.Duration, error) {
		return probeTargets(network, first, func(attempt context.Context, target int) (time.Duration, error) {
			return h.https(attempt, target, dial)
		})
	})
	cascadesMu.Lock()
	defer cascadesMu.Unlock()
	if cascades[c.nodeID] != c {
		return 0, errors.Join(errHealthUnknown, xray.ErrCascadeChanged)
	}
	return d, err
}
