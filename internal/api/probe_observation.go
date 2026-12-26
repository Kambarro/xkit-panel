package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/util"
	"github.com/kambarro/xkit-panel/internal/xray"
)

func skipped(reason string) balancer.ProbeObservation { return balancer.ProbeObservation{Skip: reason} }

func (s *Server) observeNodePath(ctx context.Context, n store.Node) balancer.ProbeObservation {
	slot := s.pathSlot(n.ID)
	if !util.LockProbe(ctx, &slot.mu) {
		if ctx.Err() != nil {
			return skipped(balancer.CheckCancelled)
		}
		return skipped(balancer.PathBusy)
	}
	defer slot.mu.Unlock()
	job := lookupApplyJob(n.ID)
	if status, _, _, _ := applyJobStatus(n.ID); status == "pending" {
		return skipped(balancer.PathChanged)
	}
	current := s.pathNode(n.ID)
	p, e := s.preference(n.ID)
	if e != nil || current == nil {
		return skipped(balancer.CheckUnavailable)
	}
	if !current.Enabled || current.Host != n.Host || current.Port != n.Port || (current.Tunnel != "awg" && current.Tunnel != n.Tunnel) || current.TunnelCfg != n.TunnelCfg {
		return skipped(balancer.PathChanged)
	}
	if ctx.Err() != nil {
		return skipped(balancer.CheckCancelled)
	}
	var peer *awgCascade
	var before netip.AddrPort
	if n.Health == "down" && current.Tunnel == "awg" {
		cascadesMu.Lock()
		peer = cascades[n.ID]
		cascadesMu.Unlock()
		if peer != nil && peer.client != nil {
			before, _ = peer.client.LiveEndpoint()
		}
	}
	first := slot.nextTarget
	slot.nextTarget = 1 - first
	var d time.Duration
	var ob map[string]any
	if p.Mode == "legacy" {
		d, ob, e = s.probeLegacy(ctx, *current, first)
	} else {
		if p.Host != current.Host || p.Transport != current.Tunnel || p.Port != current.Port {
			return skipped(balancer.PathChanged)
		}
		d, e = s.selectPath(ctx, slot, *current, p.Mode, false)
		ob = slot.installed
		if e == nil && s.cascadeChecks != nil && current.Tunnel != "awg" {
			e = s.cascadeChecks.running(ctx, n.ID, ob, true)
		}
	}
	if lookupApplyJob(n.ID) != job || errors.Is(e, xray.ErrCascadeChanged) {
		return skipped(balancer.PathChanged)
	}
	// Only a failure verified before the deadline survives local bookkeeping.
	deadline, bounded := ctx.Deadline()
	switch {
	case ctx.Err() == context.Canceled, e != errVerifiedFailure && bounded && !time.Now().Before(deadline):
		return skipped(balancer.CheckCancelled)
	case errors.Is(e, xray.ErrRulesBusy):
		return skipped(balancer.RulesBusy)
	case errors.Is(e, errPathBusy):
		return skipped(balancer.PathBusy)
	case errors.Is(e, errHealthUnknown):
		return skipped(balancer.CheckUnavailable)
	case e != nil:
		if slot.lastErr != e.Error() {
			s.pathEvent(n.ID, "error", e.Error())
		}
		slot.lastErr = e.Error()
		return balancer.ProbeObservation{Known: true}
	}
	slot.lastErr = ""
	out := balancer.ProbeObservation{Known: true, OK: true, RTT: float64(d) / float64(time.Millisecond)}
	if n.Health == "down" {
		// The management address alone does not identify a live outbound. Bind
		// recovery to the tested endpoint without retaining the credentials.
		endpoint := slot.endpoint
		if current.Tunnel == "awg" {
			cascadesMu.Lock()
			same := cascades[n.ID] == peer
			cascadesMu.Unlock()
			if !same || peer == nil || peer.client == nil {
				return skipped(balancer.PathChanged)
			}
			addr, err := peer.client.LiveEndpoint()
			if err != nil {
				return skipped(balancer.CheckUnavailable)
			}
			// Do not transfer a proof to a replacement peer or a roaming endpoint.
			if (p.Mode == "legacy" && before != addr) || (p.Mode != "legacy" && addr.Addr().Unmap().String() != slot.endpoint) {
				return skipped(balancer.PathChanged)
			}
			endpoint = addr.String() + "/" + peer.nodePub
		}
		raw, err := json.Marshal([]any{p.Mode, slot.active, endpoint, current.Tunnel, ob})
		if err != nil {
			return skipped(balancer.CheckUnavailable)
		}
		out.Route = sha256.Sum256(raw)
	}
	return out
}
