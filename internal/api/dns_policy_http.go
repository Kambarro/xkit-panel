package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"io"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
)

type dnsPolicyRequest struct {
	Action      string   `json:"action"`
	Scope       string   `json:"scope"`
	ID          string   `json:"id"`
	Servers     []string `json:"servers"`
	Inherit     bool     `json:"inherit"`
	Token       string   `json:"token"`
	Confirm     bool     `json:"confirm"`
	AcceptDrift bool     `json:"accept_drift"`
}

// An apply request carries only a one-use preview token. In particular it
// cannot replace the target or submit a different set of resolvers.
func readDNSPolicy(r io.Reader) (dnsPolicyRequest, bool) {
	var q dnsPolicyRequest
	var fields map[string]any
	data, err := io.ReadAll(io.LimitReader(r, 2049))
	if err != nil || len(data) > 2048 || json.Unmarshal(data, &q, json.RejectUnknownMembers(true)) != nil || json.Unmarshal(data, &fields) != nil {
		return q, false
	}
	for _, value := range fields {
		if value == nil {
			return q, false
		}
	}
	switch q.Action {
	case "status":
		return q, len(fields) == 1
	case "apply":
		return q, q.Confirm && q.Token != "" && (len(fields) == 3 || len(fields) == 4 && q.AcceptDrift)
	case "result":
		return q, len(fields) == 2 && q.Token != ""
	case "reconcile":
		return q, len(fields) == 4 && q.Confirm && fields["id"] != nil && (q.Scope == "master" && q.ID == "" || q.Scope == "node" && q.ID != "")
	case "preview":
		if len(fields) != 5 || fields["id"] == nil || fields["inherit"] == nil || q.Servers == nil || strings.TrimSpace(q.ID) != q.ID || store.ValidateExitDNS(q.Servers) != nil {
			return q, false
		}
		for _, v := range q.Servers {
			if strings.HasSuffix(v, ":53") && strings.HasPrefix(v, "tcp://") || strings.HasSuffix(v, ":443/dns-query") {
				return q, false
			}
		}
		switch q.Scope {
		case "master", "common":
			return q, q.ID == "" && !q.Inherit
		case "node", "awg":
			return q, q.ID != "" && q.Inherit == (len(q.Servers) == 0)
		}
	}
	return q, false
}

type dnsPolicyPlan struct {
	drift                                 bool
	owner                                 [32]byte
	expires                               time.Time
	scope, id, token, stamp               string
	identity                              dnsTargetIdentity
	before, after                         store.ExitDNSPolicy
	receipt, override, previous, proposed []string
}

type dnsPolicyResult struct {
	Scope string `json:"scope"`
	ID    string `json:"id"`
	State string `json:"state"`
	Token string `json:"token,omitempty"`
	owner [32]byte
}

// A fresh preview invalidates the previous offer, not the last job receipt.
// A lost receipt or panel restart must never look like a successful job.
type dnsPolicyPlans struct {
	sync.Mutex
	preview *dnsPolicyPlan
	last    dnsPolicyResult
}

func dnsPolicyError(w http.ResponseWriter, code int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	writeJSON(w, map[string]string{"state": "error", "reason": reason})
}

func (s *Server) dnsPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.requireDNSOwner(w, r) {
		return
	}
	q, valid := readDNSPolicy(r.Body)
	if !valid {
		dnsPolicyError(w, 400, "invalid")
		return
	}
	cookie, err := r.Cookie("xkit_session")
	if err != nil || cookie.Value == "" {
		dnsPolicyError(w, 403, "session")
		return
	}
	owner := sha256.Sum256([]byte(cookie.Value))
	if q.Action == "result" {
		s.dnsPlans.Lock()
		result := s.dnsPlans.last
		s.dnsPlans.Unlock()
		if result.Token != q.Token || result.owner != owner {
			dnsPolicyError(w, 404, "unconfirmed")
			return
		}
		writeJSON(w, result)
		return
	}
	if !s.dnsBusy.CompareAndSwap(false, true) {
		dnsPolicyError(w, 409, "busy")
		return
	}
	dispatched := false
	defer func() {
		if !dispatched {
			s.dnsBusy.Store(false)
		}
	}()
	switch q.Action {
	case "status":
		s.dnsPolicyStatus(w, r)
	case "reconcile":
		ctx, stop := context.WithTimeout(r.Context(), 120*time.Second)
		defer stop()
		err := s.reconcileDNSDecision(ctx, q.ID)
		if err != nil && !errors.Is(err, nodesapi.ErrDNSReverted) {
			dnsPolicyError(w, 409, "unconfirmed")
			return
		}
		writeJSON(w, map[string]any{"state": "reconciled", "id": q.ID, "scope": q.Scope, "reverted": errors.Is(err, nodesapi.ErrDNSReverted)})
	case "preview":
		s.dnsPlans.Lock()
		s.dnsPlans.preview = nil
		s.dnsPlans.Unlock()
		ctx, stop := context.WithTimeout(r.Context(), 120*time.Second)
		defer stop()
		p, reason := s.planDNS(ctx, q)
		if p == nil {
			dnsPolicyError(w, 409, reason)
			return
		}
		p.expires = time.Now().Add(2 * time.Minute)
		p.owner = owner
		p.token = rand.Text()
		s.dnsPlans.Lock()
		s.dnsPlans.preview = p
		s.dnsPlans.Unlock()
		writeJSON(w, map[string]any{"state": "preview", "scope": p.scope, "id": p.id, "token": p.token, "drift": p.drift, "restart": p.scope == "master" || p.scope == "node", "previous": p.previous, "proposed": p.proposed})
	case "apply":
		s.dnsPlans.Lock()
		p := s.dnsPlans.preview
		if p == nil || p.token != q.Token || p.owner != owner || p.drift != q.AcceptDrift {
			s.dnsPlans.Unlock()
			dnsPolicyError(w, 409, "changed")
			return
		}
		s.dnsPlans.preview = nil
		s.dnsPlans.Unlock()
		if !s.currentDNSPlan(r.Context(), p) {
			dnsPolicyError(w, 409, "changed")
			return
		}
		result := dnsPolicyResult{Scope: p.scope, ID: p.id, Token: p.token, State: "running", owner: owner}
		s.dnsPlans.Lock()
		s.dnsPlans.last = result
		s.dnsPlans.Unlock()
		dispatched = true
		go s.runDNSPlan(p)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		writeJSON(w, result)
	}
}

func (s *Server) dnsPolicyStatus(w http.ResponseWriter, r *http.Request) {
	type node struct {
		dnsTarget
		Applied  []string `json:"applied"`
		Override []string `json:"override"`
		Pending  bool     `json:"pending"`
	}
	fail := func() { dnsPolicyError(w, 503, "unavailable") }
	policy, err := s.store.ExitDNSPolicy()
	if err != nil {
		fail()
		return
	}
	pending, err := s.store.PendingExitDNS("")
	if err != nil {
		fail()
		return
	}
	targets, err := s.listDNSTargets(r.Context())
	if err != nil {
		fail()
		return
	}
	nodes := make([]node, 0, len(targets))
	for _, n := range targets {
		applied, override, err := s.dnsReceipt(n.ID, n.AWG, policy)
		if err != nil {
			fail()
			return
		}
		unknown, err := s.store.PendingExitDNS(n.ID)
		if err != nil {
			fail()
			return
		}
		nodes = append(nodes, node{n, append([]string{}, applied...), append([]string{}, override...), unknown})
	}
	writeJSON(w, map[string]any{"state": "ready", "master": policy.Master, "common": policy.Common, "pending": pending, "nodes": nodes})
}

func (s *Server) dnsReceipt(id string, awg bool, p store.ExitDNSPolicy) ([]string, []string, error) {
	if awg {
		return s.store.AWGDNSReceipt(id)
	}
	current, err := s.store.EffectiveExitDNS(id)
	return current, p.Overrides[id], err
}

func dnsDefault(list []string, awg bool) []string {
	if len(list) > 0 {
		return list
	}
	if awg {
		return []string{defaultCascadeDNS}
	}
	return realXrayDNS(list)
}

func (s *Server) planDNS(ctx context.Context, q dnsPolicyRequest) (*dnsPolicyPlan, string) {
	before, err := s.store.ExitDNSPolicy()
	if err != nil {
		return nil, "unavailable"
	}
	p := &dnsPolicyPlan{id: q.ID, scope: q.Scope, before: before, after: before}
	if q.Scope == "common" {
		p.previous, p.proposed = before.Common, q.Servers
		p.after.Common = q.Servers
		return p, ""
	}
	if pending, err := s.store.PendingExitDNS(q.ID); err != nil || pending {
		return nil, "unconfirmed"
	}
	awg := q.Scope == "awg"
	if q.ID != "" {
		p.identity, err = s.dnsIdentity(ctx, q.ID)
		if err != nil || p.identity.AWG != awg {
			return nil, "changed"
		}
		p.after.Overrides = maps.Clone(before.Overrides)
		if q.Inherit {
			delete(p.after.Overrides, q.ID)
		} else {
			p.after.Overrides[q.ID] = q.Servers
		}
	} else {
		p.after.Master = q.Servers
	}
	p.receipt, p.override, err = s.dnsReceipt(q.ID, awg, before)
	if err != nil {
		return nil, "unavailable"
	}
	p.proposed = dnsDefault(p.after.Proposed(q.ID), awg)
	if awg {
		if validateAWGDNS(p.proposed) != nil {
			return nil, "unsupported"
		}
		p.previous, err = s.previewAWGDNS(ctx, q.ID, p.after.Proposed(q.ID))
	} else {
		p.previous, p.stamp, err = s.previewXrayDNS(ctx, q.ID, p.proposed)
	}
	if errors.Is(err, nodesapi.ErrDNSUnconfirmed) {
		return nil, "unconfirmed"
	}
	if errors.Is(err, errXrayDNSBusy) || errors.Is(err, errAWGDNSUnavailable) || ctx.Err() != nil {
		return nil, "unavailable"
	}
	if err != nil {
		return nil, "verification_failed"
	}
	if reason := p.compareDisk(); reason != "" {
		return nil, reason
	}
	return p, ""
}

// After restoring an older database, the node may legitimately be ahead.
// The worker has verified ownership and issued a stamp covering the exact
// file and process. Keep the old DB receipt for CAS; show the actual file to
// the owner. Never adopt the file implicitly or during startup/MTU repair.
func (p *dnsPolicyPlan) compareDisk() string {
	if slices.Equal(p.previous, dnsDefault(p.receipt, p.scope == "awg")) {
		return ""
	}
	if p.scope != "node" || p.id == "" || p.stamp == "" || len(p.previous) == 0 || store.ValidateExitDNS(p.previous) != nil {
		return "changed"
	}
	p.drift = true
	return ""
}

func (s *Server) currentDNSPlan(ctx context.Context, p *dnsPolicyPlan) bool {
	if !time.Now().Before(p.expires) || ctx.Err() != nil {
		return false
	}
	before, err := s.store.ExitDNSPolicy()
	if err != nil || !reflect.DeepEqual(before, p.before) {
		return false
	}
	if p.scope == "common" {
		return true
	}
	if p.id != "" {
		n, err := s.dnsIdentity(ctx, p.id)
		if err != nil || n != p.identity {
			return false
		}
	}
	if pending, err := s.store.PendingExitDNS(p.id); err != nil || pending {
		return false
	}
	applied, override, err := s.dnsReceipt(p.id, p.scope == "awg", before)
	return err == nil && slices.Equal(applied, p.receipt) && slices.Equal(override, p.override)
}

func (s *Server) runDNSPlan(p *dnsPolicyPlan) {
	state := "unconfirmed"
	defer func() {
		s.dnsPlans.Lock()
		s.dnsPlans.last.State = state
		s.dnsBusy.Store(false)
		s.dnsPlans.Unlock()
	}()
	ctx, cancel := context.WithTimeout(s.botCtx(), 125*time.Second)
	defer cancel()
	if !s.currentDNSPlan(ctx, p) {
		state = "failed"
		return
	}
	var err error
	if p.scope == "common" || p.scope == "awg" {
		release, e := panelupdate.AcquireJob(restoreDBPath())
		if e != nil {
			state = "failed"
			return
		}
		defer release()
		if p.scope == "common" {
			err = s.store.SaveExitDNSPolicy(p.before, p.after)
		} else {
			err = s.applyAWGDNSWithCommit(ctx, p.id, p.previous, p.after.Proposed(p.id), func() error {
				if n, e := s.dnsIdentity(ctx, p.id); e != nil || n != p.identity {
					return store.ErrExitDNSConflict
				}
				return s.store.ActivateAWGDNS(p.id, p.before, p.receipt, p.override, p.after.Overrides[p.id])
			})
		}
	} else {
		err = s.commitXrayDNS(ctx, p.id, p.proposed, p.stamp, p.before, p.after, p.receipt)
	}
	switch {
	case errors.Is(err, nodesapi.ErrDNSReverted):
		state = "reverted"
	case errors.Is(err, nodesapi.ErrDNSUnconfirmed):
		state = "unconfirmed"
	case err != nil:
		state = "failed"
	default:
		state = "applied"
	}
	if p.scope == "common" || p.scope == "awg" {
		severity := "ok"
		if state != "applied" {
			severity = "warn"
		}
		s.store.AddEvent("dns_policy", severity, "DNS: "+p.scope+" → "+state, "{}")
	}
}
