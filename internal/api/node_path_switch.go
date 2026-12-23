package api

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/pathpolicy"
	"github.com/kambarro/xkit-panel/internal/store"
)

func pathIP(paths nodesapi.NodePaths, key string) string {
	p := paths.IPv4
	if key == "ipv6" {
		p = paths.IPv6
	} else if key != "ipv4" {
		return ""
	}
	if p.State != "ready" && p.State != "verified" {
		return ""
	}
	return p.Node
}

// Probe before committing. A positive survey or an open port is not a
// substitute for a successful data exchange through the production endpoint.
func (s *Server) selectPath(ctx context.Context, slot *pathSlot, n store.Node, mode string, manual bool) (time.Duration, error) {
	return s.selectWithAWG(ctx, slot, n, mode, manual, awgPathOps{
		guarded: func(c context.Context, id, ip string) (time.Duration, error) {
			return s.changeAWGPath(c, id, ip, false, 1-slot.nextTarget)
		},
		explicit: s.switchAWGPathExplicit,
		spare: func(c context.Context, p nodesapi.AddressPath) (time.Duration, error) {
			return s.nodesAPI().CheckSpareAWG(c, n.ID, n.Host, n.Port, p.Master, p.Node)
		},
	})
}

type awgPathOps struct {
	guarded, explicit func(context.Context, string, string) (time.Duration, error)
	spare             func(context.Context, nodesapi.AddressPath) (time.Duration, error)
}

func (s *Server) selectWithAWG(ctx context.Context, slot *pathSlot, n store.Node, mode string, manual bool, peer awgPathOps) (time.Duration, error) {
	old, e := s.preference(n.ID)
	if e != nil {
		return 0, e
	}
	if !manual && (old.Mode == "legacy" || old.Mode != mode || old.Host != n.Host || old.Transport != n.Tunnel || old.Port != n.Port) {
		return 0, errors.New("Настройки ноды изменились: выберите маршрут заново")
	}
	ops := s.pathOperations()
	background := !manual && s.cascadeChecks != nil
	if background && n.Tunnel != "awg" {
		raw, err := s.cascadeChecks.snapshot()
		if err != nil {
			return 0, errHealthUnknown
		}
		local := *ops
		local.test = func(attempt context.Context, n store.Node, ip string) (map[string]any, time.Duration, error) {
			ob, e := pathOutbound(raw, n.ID, ip, s.store.NodeMTU(n.ID))
			if e != nil {
				return nil, 0, errHealthUnknown
			}
			d, e := s.cascadeChecks.outbound(attempt, n, ob, 1-slot.nextTarget)
			return ob, d, e
		}
		ops = &local
	}
	now := time.Now()
	awg := n.Tunnel == "awg"
	before := slot.paths
	if slot.active == "ipv4" {
		before.IPv4 = nodesapi.AddressPath{Node: slot.endpoint, State: "ready"}
	} else if slot.active == "ipv6" {
		before.IPv6 = nodesapi.AddressPath{Node: slot.endpoint, State: "ready"}
	}
	previous := slot.active
	if previous == "" {
		previous = "legacy"
	}
	var selected string
	var d time.Duration
	candidates := make(map[string]map[string]any)
	samples := make(map[string]time.Duration)
	endpoints := make(map[string]string)
	if mode != "legacy" {
		if manual || now.Sub(slot.checked) > 5*time.Minute {
			slot.paths = ops.discover(ctx, n.ID, n.Host)
			slot.checked = time.Now()
		}
		history := s.history(n, slot)
		dirty := false
		defer func() {
			if dirty {
				s.saveHistory(n, history)
			}
		}()
		record := func(family string, ok bool, d time.Duration, isolated bool) {
			// Probing the last working endpoint during an inventory outage is
			// useful for liveness, not evidence about the newly advertised IP.
			if ctx.Err() != nil || (!isolated && (endpoints[family] == "" || endpoints[family] != pathIP(slot.paths, family))) {
				return
			}
			history.family(family).History.Record(time.Now(), ok, d, isolated)
			dirty = true
		}
		probeBudget, installReserve := 10*time.Second, 3*time.Second
		if deadline, ok := ctx.Deadline(); ok && background {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return 0, errHealthUnknown
			}
			// Reserve time for installing the chosen path. Auto/optimal may require
			// two attempts on the preferred family plus one on the alternate family.
			installReserve = remaining / 8
			probeBudget = remaining - installReserve
			if mode == "auto" || mode == "optimal" {
				probeBudget /= 3
			}
		}
		unavailable := false
		attempted := false
		verified := false
		primaryHealthy := false
		rollbackFailed := false
		testEndpoint := func(family, ip string, explicit bool) bool {
			primaryHealthy = false
			if ip == "" || ctx.Err() != nil {
				return false
			}
			endpoints[family] = ip
			attempt, cancel := context.WithTimeout(ctx, probeBudget)
			defer cancel()
			var err error
			if awg {
				switchPeer := peer.guarded
				if explicit {
					switchPeer = peer.explicit
				}
				samples[family], err = switchPeer(attempt, n.ID, ip)
				if err == nil || errors.Is(err, errAWGRollback) {
					rollbackFailed = err != nil
				}
			} else {
				candidates[family], samples[family], err = ops.test(attempt, n, ip)
			}
			if errors.Is(err, errHealthUnknown) {
				unavailable = true
				return false
			}
			attempted = true
			primaryHealthy = errors.Is(err, errAWGPrimaryHealthy)
			if !primaryHealthy {
				record(family, err == nil, samples[family], false)
			}
			verified = verified || err == nil
			return err == nil
		}
		check := func(family string) bool {
			// Retrying another endpoint cannot validate a replaced SOCKS outbound.
			if background && awg && unavailable {
				return false
			}
			ip := pathIP(slot.paths, family)
			// An inventory outage isn't evidence of data-plane failure.
			if !manual && ip == "" && family == previous {
				ip = slot.endpoint
			}
			if testEndpoint(family, ip, manual) {
				return true
			}
			// Inventory may have changed the IP within the same family.
			return primaryHealthy && family == previous && ip != slot.endpoint && testEndpoint(previous, slot.endpoint, false)
		}
		active := old.Active
		if manual {
			active = ""
		}
		monitor := pathpolicy.Monitor{Check: check, AWG: awg, Spare: check, Prefer: func(candidate, current string) bool {
			// Initial AWG selection compares isolated probes before any endpoint is active.
			if ip := endpoints[current]; ip != "" && ip != history.family(current).Node {
				return false
			}
			q := s.pathQuality(n, slot, time.Now())
			return pathpolicy.Better(q[candidate], q[current])
		}}
		if awg {
			monitor.Promote = func(family string) bool {
				// After the spare probe, reserve a second attempt to verify rollback.
				if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 2*probeBudget+installReserve {
					return false
				}
				return testEndpoint(family, pathIP(slot.paths, family), true)
			}
			monitor.Spare = func(family string) bool {
				p := familyAddress(slot.paths, family)
				if background || pathIP(slot.paths, family) == "" || nodesapi.SurveyRunning(n.ID) || ctx.Err() != nil {
					return false
				}
				probe, stop := context.WithTimeout(ctx, probeBudget)
				defer stop()
				duration, err := peer.spare(probe, p)
				record(family, err == nil, duration, true)
				return err == nil
			}
		}
		// A spare is optional once a working outbound is available. Leave
		// room for installation; don't record skipped probes as outages.
		spare := monitor.Spare
		monitor.Spare = func(family string) bool {
			if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < probeBudget+installReserve {
				// Initial optimal Xray selection still needs its first success.
				if awg || verified {
					return false
				}
			}
			return spare(family)
		}
		selected = slot.policy.Select(now, mode, active, monitor)
		// A failed promotion normally leaves the verified route intact. If
		// rollback failed, re-confirm its exact IP, not the inventory address.
		if rollbackFailed && (selected == "" || !testEndpoint(selected, endpoints[selected], false)) {
			return 0, errAWGRollback
		}
		// The guard may have caught recovery after both active probes failed.
		if selected == "" && primaryHealthy && testEndpoint(previous, slot.endpoint, false) {
			selected = previous
		}
		if selected == "" && background && (unavailable || !attempted) {
			return 0, errHealthUnknown
		}
		if selected == "" {
			return 0, errors.New("Не подтверждена передача данных через рабочий туннель. Проверьте адрес, порт и доступность ноды")
		}
		d = samples[selected]
	} else {
		selected = "legacy"
	}
	install := func(c context.Context, family string, ob map[string]any, paths nodesapi.NodePaths) error {
		if awg {
			_, err := peer.explicit(c, n.ID, pathIP(paths, family))
			return err
		}
		return ops.install(c, n.ID, ob)
	}
	// Xray's in-memory route may have disappeared on restart. Reconciliation
	// is idempotent. AWG already changed its endpoint in the verified attempt.
	if !awg || selected == "legacy" {
		if err := install(ctx, selected, candidates[selected], slot.paths); err != nil {
			if background {
				return 0, errHealthUnknown
			}
			return 0, errors.New("Не удалось подтвердить переключение маршрута")
		}
	}
	next := pathPreference{Mode: mode, Active: selected, Host: n.Host, Transport: n.Tunnel, Port: n.Port}
	if old != next {
		b, _ := json.Marshal(next)
		if err := s.store.SetSetting(pathKey(n.ID), string(b)); err != nil {
			rollback, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if install(rollback, previous, slot.installed, before) != nil {
				return 0, errors.New("Ошибка сохранения и отката маршрута. Требуется проверка ноды")
			}
			return 0, errors.New("Не удалось сохранить выбор, возвращён прежний маршрут")
		}
	}
	if selected != previous || old.Mode != mode {
		slot.policy.Changed(now)
		names := map[string]string{"legacy": "исходный маршрут", "ipv4": "IPv4", "ipv6": "IPv6"}
		message := names[previous] + " → " + names[selected]
		s.pathEvent(n.ID, "ok", message)
		if !manual && previous != "legacy" && s.botMgr != nil && now.Sub(slot.lastAlert) >= time.Duration(s.store.BalancerSettings().NotifyCooldownMin)*time.Minute {
			slot.lastAlert = now
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = s.botMgr.SendAdmin(ctx, "Маршрут мастер → нода "+n.ID+": "+message)
			}()
		}
	}
	slot.active = selected
	slot.installed = candidates[selected]
	slot.endpoint = endpoints[selected]
	slot.lastErr = ""
	return d, nil
}

func (s *Server) probeNodePath(ctx context.Context, n store.Node) (handled, ok bool, elapsedMS float64) {
	slot := s.pathSlot(n.ID)
	if !slot.mu.TryLock() {
		return false, false, 0
	}
	defer slot.mu.Unlock()
	job := lookupApplyJob(n.ID)
	if status, _, _, _ := applyJobStatus(n.ID); status == "pending" {
		return false, false, 0
	}
	current := s.pathNode(n.ID)
	p, e := s.preference(n.ID)
	if e != nil || current == nil || !current.Enabled || current.Host != n.Host || current.Port != n.Port || (current.Tunnel != "awg" && current.Tunnel != n.Tunnel) || current.TunnelCfg != n.TunnelCfg || ctx.Err() != nil {
		return false, false, 0
	}
	first := slot.nextTarget
	slot.nextTarget = 1 - first
	var d time.Duration
	if p.Mode == "legacy" {
		d, e = s.probeLegacy(ctx, *current, first)
	} else {
		if p.Host != current.Host || p.Transport != current.Tunnel || p.Port != current.Port {
			return false, false, 0
		}
		d, e = s.selectPath(ctx, slot, *current, p.Mode, false)
		if e == nil && s.cascadeChecks != nil && current.Tunnel != "awg" {
			e = s.cascadeChecks.running(ctx, n.ID, slot.installed, true)
		}
	}
	if lookupApplyJob(n.ID) != job || errors.Is(e, errHealthUnknown) || errors.Is(ctx.Err(), context.Canceled) {
		return false, false, 0
	}
	if e != nil {
		if slot.lastErr != e.Error() {
			s.pathEvent(n.ID, "error", e.Error())
		}
		slot.lastErr = e.Error()
		return true, false, 0
	}
	slot.lastErr = ""
	return true, true, float64(d) / float64(time.Millisecond)
}
