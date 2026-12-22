package balancer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	router "github.com/xtls/xray-core/app/router"
	"google.golang.org/protobuf/proto"
	"slices"
)

var errSessionChanged = errors.New("online state changed before routing commit")

// Caller holds LockRules from reading the assignment snapshot through commit.
// Keep the config writer lock through compensation: never restore over a newer outbound.
func (b *Balancer) applyBatch(ctx context.Context, in *routingInputs, changes []store.Assignment, verify func() error) error {
	pb, raw, err := in.userRules(changes)
	if err != nil {
		return err
	}
	oldPB := pb
	if len(changes) > 0 {
		oldPB, _, err = in.userRules(nil)
		if err != nil {
			return err
		}
	}
	writes := in.guardedWrites(changes)
	masterConfigMu.Lock()
	defer masterConfigMu.Unlock()
	old, err := os.ReadFile(masterConfigPath)
	if err != nil {
		return err
	}
	next, err := renderRoutingConfig(old, in.mode, in.hasNodes, in.datFile, in.always, raw)
	if err != nil {
		return err
	}
	sameDisk := bytes.Equal(bytes.TrimSpace(old), next)
	changedUsers := len(changes) > 0 && !proto.Equal(&router.Config{Rule: oldPB}, &router.Config{Rule: pb})
	// A failed sync can leave only the file restored while Xray still denies traffic.
	if in.recovering && !slices.ContainsFunc(pb, func(r *router.RoutingRule) bool {
		return strings.HasPrefix(r.GetRuleTag(), "budget-deny-")
	}) {
		changedUsers = true
	}
	if sameDisk && !changedUsers {
		if verify != nil {
			if err := verify(); err != nil {
				return err
			}
		}
		return b.store.SetAssignmentBatch(ctx, writes)
	}
	previous, err := parseRoutingSnapshot(old)
	if err != nil {
		return err
	}
	proposed, err := parseRoutingSnapshot(next)
	if err != nil {
		return err
	}
	liveChanged := changedUsers || !proto.Equal(previous, proposed)
	restore := func(cause error, diskChanged bool) error {
		if diskChanged {
			if err := WriteConfigAtomic(masterConfigPath, old); err != nil {
				cause = errors.Join(cause, fmt.Errorf("restore previous config: %w", err))
			}
		}
		if liveChanged {
			rc, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := b.xray.ReplaceRules(rc, previousLiveRules(previous, oldPB), previous.BalancingRule); err != nil {
				cause = errors.Join(cause, fmt.Errorf("restore previous routing failed: %w", err))
				_ = b.store.AddEvent("routing", "error", cause.Error(), "{}")
			}
		}
		return cause
	}
	if verify != nil {
		if err := verify(); err != nil {
			return err
		}
	}
	if liveChanged {
		if err := b.xray.ReplaceRules(ctx, MergeSurveyRules(proposed.Rule), proposed.BalancingRule); err != nil {
			return restore(err, false)
		}
	}
	if !sameDisk {
		if err := WriteConfigAtomic(masterConfigPath, next); err != nil {
			// Directory fsync may fail after a successful rename.
			return restore(err, true)
		}
	}
	if err := b.store.SetAssignmentBatch(ctx, writes); err != nil {
		return restore(err, !sameDisk)
	}
	return nil
}

// A health change can make SQL-derived user rules differ from the last published
// routes. Restore the saved targets in the same live precedence as SyncRules.
func previousLiveRules(snapshot *router.Config, prior []*router.RoutingRule) []*router.RoutingRule {
	// Preserve the exact old order, including foreign rules. Only fill missing
	// point assignments that were live but not yet persisted.
	out := slices.Clone(snapshot.Rule)
	seen, covered := map[string]bool{}, map[string]bool{}
	for _, r := range out {
		tag := r.GetRuleTag()
		seen[tag] = true
		if strings.HasPrefix(tag, "c:") && len(r.UserEmail) == 1 {
			covered[r.UserEmail[0]] = true
		}
	}
	for _, r := range prior {
		tag := r.GetRuleTag()
		// Restore historical filter membership only from the saved snapshot.
		if policyRank(tag) < 0 || policyRank(tag) == 2 || seen[tag] || (strings.HasPrefix(tag, "c:") && len(r.UserEmail) == 1 && covered[r.UserEmail[0]]) {
			continue
		}
		awg := isManagedAWGRule(tag)
		at := len(out)
		for i, v := range out {
			other := v.GetRuleTag()
			if awg && !isManagedAWGRule(other) {
				at = i
				break
			}
			if !awg && isManagedAWGRule(other) {
				continue
			}
			if isUserRuleTag(other) || isManagedAWGRule(other) || isManagedRuleTag(other) {
				if policyRank(other) > policyRank(tag) {
					at = i
					break
				}
			} else if other != "api" && isCatchAllRule(v) {
				at = i
				break
			}
		}
		out = slices.Insert(out, at, r)
		seen[tag] = true
	}
	return MergeSurveyRules(out)
}
func (in *routingInputs) guardedWrites(changes []store.Assignment) []store.AssignmentChange {
	if len(changes) == 0 {
		return nil
	}
	writes := make([]store.AssignmentChange, 0, len(changes))
	for _, a := range changes {
		w := store.AssignmentChange{Assignment: a, ClientCountry: in.countryByEmail[a.Email]}
		rows := in.byEmail[a.Email]
		for _, prev := range rows {
			if a.Country == prev.Country {
				w.PreviousNode = prev.NodeID
				break
			}
		}
		if prev := in.base[a.Email]; prev != nil {
			if n := in.nodeByID[prev.NodeID]; n != nil && (!n.Enabled || n.Health == "down" || n.Billing.Limited()) {
				w.FailedSource = prev.NodeID
			}
		}
		writes = append(writes, w)
	}
	return writes
}
