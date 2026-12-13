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
	"github.com/kambarro/xkit-panel/internal/xray"
	router "github.com/xtls/xray-core/app/router"
	"google.golang.org/protobuf/proto"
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
		if err := b.xray.ReplaceRules(ctx, MergeSurveyRules(rebuildRules(proposed.Rule, pb)), proposed.BalancingRule); err != nil {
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
	var users []*router.RoutingRule
	var deny *router.RoutingRule
	// Old point assignments could be in SQLite/live but not yet on disk. Keep
	// the saved order and targets; fill missing identities from that prior batch.
	seen := map[string]bool{}
	covered := map[string]bool{}
	add := func(r *router.RoutingRule) {
		if r.GetRuleTag() == xray.ManagedAWGRulePrefix+"deny" {
			deny = r
		} else {
			users = append(users, r)
		}
	}
	for _, r := range snapshot.Rule {
		tag := r.GetRuleTag()
		if isUserRuleTag(tag) || isManagedAWGRule(tag) {
			seen[tag] = true
			if strings.HasPrefix(tag, "c:") && len(r.UserEmail) == 1 {
				covered[r.UserEmail[0]] = true
			}
			add(r)
		}
	}
	for _, r := range prior {
		if seen[r.GetRuleTag()] || (strings.HasPrefix(r.GetRuleTag(), "c:") && len(r.UserEmail) == 1 && covered[r.UserEmail[0]]) {
			continue
		}
		add(r)
	}
	if deny != nil {
		users = append(users, deny)
	}
	return MergeSurveyRules(rebuildRules(snapshot.Rule, users))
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
			if n := in.nodeByID[prev.NodeID]; n != nil && (!n.Enabled || n.Health == "down") {
				w.FailedSource = prev.NodeID
			}
		}
		writes = append(writes, w)
	}
	return writes
}
