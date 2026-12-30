package api

import (
	"context"
	"encoding/json/v2"
	"maps"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Called under the maintenance lock. Keep durable ownership evidence even
// across a crash between nginx reload and the UFW transaction. A pending
// binding is never a request to open a port at startup or through Doctor.
func (s *Server) saveCover(sites coverRegistry, tag string, next coverRecord) error {
	current, err := s.readCovers()
	if err != nil || !maps.Equal(current, sites) {
		return errCoverChanged
	}
	if next.Port == 0 {
		delete(current, tag)
	} else {
		current[tag] = next
	}
	body, err := json.Marshal(current)
	if err != nil || s.store.SetSetting(coverSetting, string(body)) != nil {
		return errCoverManual
	}
	actual, err := s.readCovers()
	if err != nil || !maps.Equal(actual, current) {
		return errCoverManual
	}
	if next.Port == 0 {
		delete(sites, tag)
	} else {
		sites[tag] = next
	}
	return nil
}

func (s *Server) closeLegacyCover(ctx context.Context, sites coverRegistry, p coverPlan) error {
	if p.Tag != "" || !p.Available || p.State != "legacy" || p.RuleID == "" || ctx.Err() != nil {
		return errCoverChanged
	}
	if err := s.cover.driver.updateRules(ctx, p.Port, false, p.RuleStamp, p.RuleID); err != nil {
		return errCoverManual
	}
	after := s.coverPlan(ctx, "", sites)
	if after.State != "off" || after.Firewall != "missing" {
		return errCoverManual
	}
	return nil
}

func (s *Server) enableCover(ctx context.Context, sites coverRegistry, p coverPlan) error {
	if p.Tag == "" || !p.Available || p.Enabled || !p.Live || p.State != "off" || ctx.Err() != nil {
		return errCoverChanged
	}
	d := s.cover.driver
	rec := coverRecord{Port: p.Port, Web: randHex(16), Pending: true}
	if p.Firewall == "missing" {
		rec.Rule = newCoverOwner()
	}
	if err := s.saveCover(sites, p.Tag, rec); err != nil {
		return err
	}
	addedRule := false
	undo := func() error {
		if addedRule && !s.undoCoverRule(ctx, p, rec) {
			return errCoverManual
		}
		rollback, stop := context.WithTimeout(context.WithoutCancel(ctx), 90*time.Second)
		defer stop()
		plan := s.coverPlan(rollback, p.Tag, sites)
		// Never let site cleanup remove an unconfirmed or reappearing rule.
		if !plan.Available || plan.Binding != rec || plan.Firewall == "owned" || s.disableCover(rollback, sites, plan) != nil {
			return errCoverManual
		}
		return errCoverChanged
	}
	if err := d.updateWeb(ctx, p.Port, true, p.WebStamp, rec.Web); err != nil {
		return undo()
	}
	fresh := s.coverPlan(ctx, p.Tag, sites)
	if !fresh.Live || !fresh.Available || fresh.Input != p.Input || fresh.Web != "ready" || fresh.WebID != rec.Web || fresh.Firewall != p.Firewall || fresh.RuleStamp != p.RuleStamp || ctx.Err() != nil {
		return undo()
	}
	if rec.Rule != "" {
		if err := d.updateRules(ctx, p.Port, true, fresh.RuleStamp, rec.Rule); err != nil {
			return undo()
		}
		addedRule = true
	}
	final := s.coverPlan(ctx, p.Tag, sites)
	if !final.Live || !final.Available || final.Input != p.Input || final.Web != "ready" || final.WebID != rec.Web || !final.reachable() || ctx.Err() != nil {
		return undo()
	}
	rec.Pending = false
	if s.saveCover(sites, p.Tag, rec) != nil {
		rec.Pending = true
		return undo()
	}
	return nil
}

func (p coverPlan) reachable() bool {
	if p.Binding.Rule == "" {
		return p.Firewall == "allowed"
	}
	return p.Firewall == "owned" && p.RuleID == p.Binding.Rule
}

func (s *Server) openCoverRule(ctx context.Context, sites coverRegistry, p coverPlan) error {
	rec := p.Binding
	if err := s.cover.driver.refreshWeb(ctx, p.Port, p.WebStamp, rec.Web); err != nil {
		return err
	}
	// If an existing administrator allowance was later removed, ownership
	// starts only with the separately confirmed replacement, never retroactively.
	if rec.Rule == "" {
		rec.Rule = newCoverOwner()
		if err := s.saveCover(sites, p.Tag, rec); err != nil {
			return err
		}
	}
	now := s.coverPlan(ctx, p.Tag, sites)
	p.Binding = rec
	if !now.canRepair() || now.stamp() != p.stamp() || ctx.Err() != nil {
		return errCoverChanged
	}
	if err := s.cover.driver.updateRules(ctx, p.Port, true, p.RuleStamp, rec.Rule); err != nil {
		return errCoverManual
	}
	after := s.coverPlan(ctx, p.Tag, sites)
	if after.State == "ready" && after.Input == p.Input && after.reachable() && ctx.Err() == nil {
		return nil
	}
	if !s.undoCoverRule(ctx, p, rec) {
		return errCoverManual
	}
	return errCoverChanged
}

// Only after a confirmed add, still under the caller's maintenance lock.
// A failed TLS probe cannot establish nginx ownership, but need not leave TCP open.
func (s *Server) undoCoverRule(parent context.Context, p coverPlan, rec coverRecord) bool {
	ctx, stop := context.WithTimeout(context.WithoutCancel(parent), 60*time.Second)
	defer stop()
	d := s.cover.driver
	state, stamp, owner := d.inspectRules(ctx, p.Port)
	if state != "owned" || stamp == "" || rec.Rule == "" || owner != rec.Rule || rec.Port != p.Port {
		return false
	}
	sites, err := s.readCovers()
	if err != nil || sites[p.Tag] != rec {
		return false
	}
	ib, err := s.store.GetInbound(p.Tag)
	if err != nil || ib == nil || firstStamp(*ib) != p.Input || d.conflict(p.Port) || !coverLocked() || ctx.Err() != nil {
		return false
	}
	if d.updateRules(ctx, p.Port, false, stamp, owner) != nil {
		return false
	}
	state, stamp, owner = d.inspectRules(ctx, p.Port)
	return ctx.Err() == nil && state == "missing" && stamp != "" && owner == ""
}

func (s *Server) disableCover(ctx context.Context, sites coverRegistry, p coverPlan) error {
	rec := p.Binding
	if p.Tag == "" || !p.Enabled || !p.Available || sites[p.Tag] != rec || rec.Port != p.Port || ctx.Err() != nil {
		return errCoverChanged
	}
	d := s.cover.driver
	if !rec.Pending {
		rec.Pending = true
		if err := s.saveCover(sites, p.Tag, rec); err != nil {
			return err
		}
	}
	// A failed withdrawal must never reopen a closed port. A later owner
	// request can finish the withdrawal using the persisted markers.
	if p.Firewall == "owned" {
		if p.RuleID == "" || p.RuleID != rec.Rule || d.updateRules(ctx, p.Port, false, p.RuleStamp, rec.Rule) != nil {
			return errCoverManual
		}
		state, _, _ := d.inspectRules(ctx, p.Port)
		if state != "missing" {
			return errCoverManual
		}
	}
	if p.Web == "ready" {
		if p.WebID != rec.Web || d.updateWeb(ctx, p.Port, false, p.WebStamp, rec.Web) != nil {
			return errCoverManual
		}
	}
	state, _, _ := d.inspectWeb(ctx, p.Port)
	if state != "absent" {
		return errCoverManual
	}
	rules, _, _ := d.inspectRules(ctx, p.Port)
	if rules != "missing" && !(rules == "allowed" && p.Firewall == "allowed") {
		return errCoverManual
	}
	return s.saveCover(sites, p.Tag, coverRecord{})
}

// Withdraw a selected site before changing the inbound identity. No website
// is ever carried across a port change, delete/recreate or event rollback.
func (s *Server) withdrawCover(ctx context.Context, ib *store.Inbound) error {
	if !isHY2SiteInput(ib) {
		return nil
	}
	sites, err := s.readCovers()
	if err != nil {
		return err
	}
	if _, ok := sites[ib.Tag]; !ok {
		return nil
	}
	release, err := panelUpdateAcquireLock()
	if err != nil {
		return errCoverChanged
	}
	defer release()
	if ctx.Err() != nil {
		return errCoverChanged
	}
	job, stop := context.WithTimeout(context.WithoutCancel(ctx), 100*time.Second)
	defer stop()
	p := s.coverPlan(job, ib.Tag, sites)
	if p.Port != ib.Port || !p.Available || !p.Enabled {
		return errCoverChanged
	}
	if err := s.disableCover(job, sites, p); err != nil {
		return err
	}
	s.store.AddEvent("cover", "ok", "Дополнительный HTTPS-сайт отключён перед изменением входа", "{}")
	return nil
}
