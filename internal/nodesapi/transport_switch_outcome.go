package nodesapi

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

type switchOutcome struct {
	switchInventory
	Committed *bool
	Actual    string
}

// A lock may still be held by the EOF rollback when the panel restarts.
func (s *switchState) outcome(ctx context.Context, p switchIntent) (*switchOutcome, error) {
	check, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	data, _ := json.Marshal(p)
	for attempt := 0; attempt < 5; attempt++ {
		cmd := s.command(check, "outcome", p.Transport)
		cmd.Stdin = bytes.NewReader(append(data, '\n'))
		raw, e := cmd.Output()
		if e != nil {
			select {
			case <-check.Done():
				return nil, errSwitchPending
			case <-time.After(time.Duration(attempt+1) * 300 * time.Millisecond):
				continue
			}
		}
		var now switchOutcome
		if json.Unmarshal(raw, &now) != nil || now.Committed == nil {
			return nil, errSwitchPending
		}
		src, dst, ok := sshEndpoints(now.Connection, s.n.ssh)
		if !ok || siteHash([]byte(src)) != p.Peer || dst != s.ip.String() || now.Page != p.Page || s.checkPage(check) != nil {
			return nil, errSwitchPending
		}
		digest, rules := p.Old, p.Rules
		if *now.Committed {
			if p.Candidate == "" || siteHash([]byte(now.Actual)) != p.Candidate {
				return nil, errSwitchPending
			}
			digest, rules = p.Candidate, p.NewRules
		}
		if now.Config != digest || siteHash([]byte(now.Rules)) != rules {
			return nil, errSwitchPending
		}
		return &now, nil
	}
	return nil, errSwitchPending
}

// Rebuild the proposed tunnel_cfg only from the authenticated pair and the
// original row. The journal contains no UUID, Xray config or private keys.
func (s *switchState) committedTarget(p switchIntent, actual string, ob map[string]any) (camoTarget, error) {
	var cfg struct {
		Inbounds []struct {
			StreamSettings struct{ RealitySettings struct{ PrivateKey string } }
		}
	}
	var master struct {
		StreamSettings struct {
			RealitySettings  struct{ PublicKey, ShortID string }
			HysteriaSettings struct{ Auth string }
			Finalmask        struct {
				UDP []struct{ Settings struct{ Password string } }
			}
		}
	}
	b, _ := json.Marshal(ob)
	if json.Unmarshal([]byte(actual), &cfg) != nil || len(cfg.Inbounds) != 1 || json.Unmarshal(b, &master) != nil {
		return camoTarget{}, errSwitchPending
	}
	tp := s.switchParams(p.Transport, p.Port, p.Share)
	st := master.StreamSettings
	tp.PrivateKey = cfg.Inbounds[0].StreamSettings.RealitySettings.PrivateKey
	tp.PublicKey, tp.ShortID = st.RealitySettings.PublicKey, st.RealitySettings.ShortID
	if p.Transport == tunnel.Hysteria2 {
		if len(st.Finalmask.UDP) != 1 {
			return camoTarget{}, errSwitchPending
		}
		tp.Hy2Pass, tp.Hy2Obfs = st.HysteriaSettings.Auth, st.Finalmask.UDP[0].Settings.Password
	}
	next := s.switchTarget(tp)
	wantMaster, me := tp.MasterOutbound(s.n.id)
	wantNode, ne := tp.NodeInbound()
	var remote struct{ Inbounds []map[string]any }
	if me != nil || ne != nil || !sameJSON(wantMaster, ob) || json.Unmarshal([]byte(actual), &remote) != nil || len(remote.Inbounds) != 1 || !sameJSON(wantNode, remote.Inbounds[0]) || siteHash([]byte(next.config)) != p.Next {
		return camoTarget{}, errSwitchPending
	}
	return next, nil
}

func (a *TransportSwitch) withMaster(ctx context.Context, id, expected string, position int, fn func(map[string]any) error) error {
	balancer.LockMasterConfig()
	defer balancer.UnlockMasterConfig()
	raw, e := a.ReadLocked()
	ob, err := tunnel.ReadMasterOutbound(raw, id)
	if e != nil || err != nil || ob == nil || switchHash(ob) != expected || ctx.Err() != nil {
		return errSwitchPending
	}
	if position >= 0 {
		// A moved handler can silently become Xray's default route on restart.
		var cfg struct{ Outbounds []struct{ Tag string } }
		if json.Unmarshal(raw, &cfg) != nil || position >= len(cfg.Outbounds) || cfg.Outbounds[position].Tag != id {
			return errSwitchPending
		}
	}
	return fn(ob)
}

func (a *TransportSwitch) restoreSwitch(ctx context.Context, s *switchState, p switchIntent, expected string, position int) error {
	// Fence stale retries against the actual journal and row while the
	// conditional file write runs. Release both locks before restarting.
	err := a.withMaster(ctx, s.n.id, expected, position, func(ob map[string]any) error {
		tx, e := a.Store.DB().BeginTx(ctx, nil)
		if e != nil {
			return errSwitchPending
		}
		defer tx.Rollback()
		if _, e = tx.ExecContext(ctx, `UPDATE settings SET value=value WHERE key=? AND value=?`, sitePendingPrefix+s.n.id, p.value()); e != nil || !s.matches(ctx, tx, p.value()) || ctx.Err() != nil {
			return errSwitchPending
		}
		if expected == p.Master {
			return nil // RestoreLocked completed before the panel stopped.
		}
		changed, e := a.RestoreLocked(s.n.id, s.master, ob)
		if e != nil || !changed {
			return errSwitchPending
		}
		return nil
	})
	if err != nil {
		return err
	}
	return a.Restart(ctx)
}

func (a *TransportSwitch) resolveSwitch(ctx context.Context, s *switchState, p switchIntent, next *camoTarget, restart bool) (bool, error) {
	now, e := s.outcome(ctx, p)
	if e != nil {
		return false, e
	}
	current, e := a.currentSwitch(ctx, s, p)
	if e != nil {
		return false, e
	}
	if !*now.Committed {
		digest := switchHash(current)
		position := -1
		needsRestart := digest != p.Master
		if needsRestart {
			if p.Candidate == "" || digest != p.Out || ctx.Err() != nil {
				return false, errSwitchPending
			}
		} else if restart && p.Candidate != "" && p.Out != p.Master && a.RollbackCandidate != nil {
			// A failed Live check alone cannot distinguish an interrupted restart from an RPC failure.
			position = p.Position
			plan := s.switchParams(p.Transport, p.Port, p.Share)
			needsRestart, e = a.RollbackCandidate(ctx, s.n.id, current, plan, p.Out)
			if e != nil {
				return false, errSwitchPending
			}
		}
		if needsRestart {
			if a.restoreSwitch(ctx, s, p, digest, position) != nil {
				return false, errSwitchPending
			}
			if now, e = s.outcome(ctx, p); e != nil || *now.Committed {
				return false, errSwitchPending
			}
			current, e = a.currentSwitch(ctx, s, p)
			if e != nil || switchHash(current) != p.Master {
				return false, errSwitchPending
			}
		}
		if !a.Live(ctx, s.n.id, current) {
			return false, errSwitchPending
		}
		return false, a.withMaster(ctx, s.n.id, p.Master, position, func(map[string]any) error { return a.changeSwitch(ctx, s, p.value(), "") })
	}
	if switchHash(current) != p.Out {
		return false, errSwitchPending
	}
	if restart {
		recovered, e := s.committedTarget(p, now.Actual, current)
		if e != nil {
			return false, e
		}
		next = &recovered
		current["settings"].(map[string]any)["address"] = s.ip.String()
		probe := a.probe
		if probe == nil {
			probe = probeSwitch
		}
		if probe(ctx, current, p.Transport, p.Port) != nil {
			return false, errSwitchPending
		}
		if now, e = s.outcome(ctx, p); e != nil || !*now.Committed {
			return false, errSwitchPending
		}
		current, e = a.currentSwitch(ctx, s, p)
		if e != nil || switchHash(current) != p.Out {
			return false, errSwitchPending
		}
	}
	if !a.Live(ctx, s.n.id, current) {
		return false, errSwitchPending
	}
	return true, a.withMaster(ctx, s.n.id, p.Out, -1, func(map[string]any) error { return a.saveSwitch(ctx, s, p, *next, now.Actual, true) })
}
