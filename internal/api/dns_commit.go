package api

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

func realXrayDNS(list []string) []string {
	if len(list) == 0 {
		return []string{"1.1.1.1", "8.8.8.8"}
	}
	return list
}

func (s *Server) commitXrayDNS(ctx context.Context, id string, servers []string, stamp string, before, after store.ExitDNSPolicy, previous []string) error {
	if s.store == nil || stamp == "" || !slices.Equal(servers, realXrayDNS(after.Proposed(id))) || store.ValidateExitDNS(servers) != nil {
		return store.ErrExitDNSConflict
	}
	if pending, err := s.store.PendingExitDNS(id); err != nil || pending {
		return nodesapi.ErrDNSUnconfirmed
	}
	tx := &dnsCommit{store: s.store, id: id, before: before, after: after, previous: slices.Clone(previous)}
	return s.applyXrayDNS(ctx, id, servers, stamp, tx.vote, tx)
}

func (s *Server) reconcileDNSDecision(ctx context.Context, id string) error {
	if s.store == nil {
		return nodesapi.ErrDNSUnconfirmed
	}
	d, err := s.store.ReadExitDNSDecision(id)
	if err != nil {
		return nodesapi.ErrDNSUnconfirmed
	}
	tx := &dnsCommit{store: s.store, id: id, decision: d}
	_, _, err = s.changeXrayDNS(ctx, id, realXrayDNS(d.Proposed), "", nil, tx)
	if err != nil && !errors.Is(err, nodesapi.ErrDNSReverted) {
		return nodesapi.ErrDNSUnconfirmed
	}
	return err
}

type dnsCommit struct {
	store         *store.Store
	id, good      string
	before, after store.ExitDNSPolicy
	previous      []string
	decision      *store.ExitDNSDecision
}

func (tx *dnsCommit) ownsMaster(raw []byte) bool {
	if tx == nil || tx.id != "" || tx.decision == nil || tx.decision.ID != "" {
		return false
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	return digest == tx.decision.Old || digest == tx.decision.Candidate
}

func (tx *dnsCommit) prepare(proof store.ExitDNSProof, good string) error {
	d, err := tx.store.BeginExitDNS(tx.id, tx.before, tx.after, tx.previous, proof, good)
	if err != nil {
		if pending, e := tx.store.PendingExitDNS(tx.id); e != nil || pending {
			return nodesapi.ErrDNSUnconfirmed
		}
		return err
	}
	tx.decision, tx.good = d, good
	return nil
}

func (tx *dnsCommit) vote() error { return tx.store.VoteExitDNS(tx.decision, tx.before, tx.good) }

func (tx *dnsCommit) finish(result error) error {
	if tx.decision == nil && result != nil {
		return result
	}
	if result != nil && !errors.Is(result, nodesapi.ErrDNSReverted) {
		return nodesapi.ErrDNSUnconfirmed
	}
	if tx.store.ResolveExitDNS(tx.decision, tx.good, result == nil) != nil {
		return nodesapi.ErrDNSUnconfirmed
	}
	return result
}

// dnsVote released the config lock while waiting for the worker to exit.
// A concurrent master edit in that interval invalidates publication.
func (tx *dnsCommit) finishApply(ctx context.Context, result error) error {
	if tx.id == "" && tx.decision != nil && (result == nil || errors.Is(result, nodesapi.ErrDNSReverted)) {
		if !balancer.LockProbeConfig(ctx) {
			return nodesapi.ErrDNSUnconfirmed
		}
		defer balancer.UnlockMasterConfig()
		want := tx.decision.Candidate
		if result != nil {
			want = tx.decision.Old
		}
		raw, err := os.ReadFile(masterConfigPath)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != want {
			return nodesapi.ErrDNSUnconfirmed
		}
	}
	return tx.finish(result)
}

// A fresh authenticated access check must be bracketed by the same durable
// receipt, file and running core. No recovery path issues another vote.
func (tx *dnsCommit) reconcile(ctx context.Context, a *nodesapi.API, target nodesapi.XrayDNSTarget, servers []string, prove func() bool) error {
	first, good, err := target.ReconcileDNS(ctx, a, tx.decision, servers)
	if first.Outcome == "restored" {
		first.Outcome = "reverted"
	}
	if err != nil || prove == nil || !prove() || ctx.Err() != nil {
		return nodesapi.ErrDNSUnconfirmed
	}
	if tx.id == "" {
		if !balancer.LockProbeConfig(ctx) {
			return nodesapi.ErrDNSUnconfirmed
		}
		defer balancer.UnlockMasterConfig()
	}
	last, verified, err := target.InspectDNS(ctx, a, tx.decision, servers)
	if err != nil || last != first || good != verified || ctx.Err() != nil {
		return nodesapi.ErrDNSUnconfirmed
	}
	tx.good = good
	if last.Outcome == "reverted" {
		return tx.finish(nodesapi.ErrDNSReverted)
	}
	return tx.finish(nil)
}
