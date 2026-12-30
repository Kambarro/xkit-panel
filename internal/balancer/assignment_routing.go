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
	"slices"
)

var errSessionChanged = errors.New("online state changed before routing commit")

// A client may already be admitted by the time its first placement fails.
func (b *Balancer) protectUnassigned(ctx context.Context, cause error) error {
	if !errors.Is(cause, ErrNoAliveNode) {
		return cause
	}
	in, err := b.routingInputs(ctx)
	if err == nil && in.recovering {
		err = b.applyBatch(ctx, in, nil, nil)
	}
	if err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

// Caller holds LockRules from reading the assignment snapshot through commit.
// Keep the config writer lock through compensation: never restore over a newer outbound.
func (b *Balancer) applyBatch(ctx context.Context, in *routingInputs, changes []store.Assignment, verify func() error) error {
	b.checkGuard = true
	pb, raw, err := in.userRules(changes)
	if err != nil {
		return err
	}
	oldPB, oldRaw := pb, raw
	if len(changes) > 0 {
		oldPB, oldRaw, err = in.userRules(nil)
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
	if !sameDisk {
		if err := MasterConfigFence(masterConfigPath, b.store); err != nil {
			if !sameRouting(old, next) {
				return err
			}
			sameDisk = true
		}
	}
	changedUsers := len(changes) > 0 && !proto.Equal(&router.Config{Rule: oldPB}, &router.Config{Rule: pb})
	previous, err := parseRoutingSnapshot(old)
	if err != nil {
		return err
	}
	proposed, err := parseRoutingSnapshot(next)
	if err != nil {
		return err
	}
	nextLive := MergeSurveyRules(proposed.Rule)
	guarded := hasRoutingGuard(pb)
	liveChanged := changedUsers || !proto.Equal(previous, proposed)
	if !liveChanged {
		// An interrupted sync can leave the file ahead of Xray.
		err := confirmRouting(ctx, b.xray, nextLive, "vless-reality")
		// A failed read must not leave an unverifiable guard in front of direct.
		if err != nil && !guarded && !errors.Is(err, errRoutingDrift) {
			return err
		}
		liveChanged = err != nil
	}
	restore := func(cause error, diskChanged bool) error {
		// A legacy or incomplete file may lack even the old sticky route.
		// In that case compensate with the guarded SQL plan, never bare direct.
		if hasRoutingGuard(oldPB) && in.unprotected(previous.Rule) {
			safe, err := renderRoutingConfig(old, in.mode, in.hasNodes, in.datFile, in.always, oldRaw)
			if err != nil {
				return errors.Join(cause, err)
			}
			snapshot, err := parseRoutingSnapshot(safe)
			if err != nil {
				return errors.Join(cause, err)
			}
			old, previous, diskChanged = safe, snapshot, true
		}
		if diskChanged {
			if err := MasterConfigFence(masterConfigPath, b.store); err != nil {
				cause = errors.Join(cause, err)
			} else if err := WriteConfigAtomic(masterConfigPath, old); err != nil {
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
	// With no assignment transaction, keep the deny on disk even if Xray is offline.
	if err := b.checkLeaseWrites(in, writes); err != nil {
		return err
	}
	persistGuard := guarded && len(writes) == 0
	if persistGuard && !sameDisk {
		if err := WriteConfigAtomic(masterConfigPath, next); err != nil {
			return err
		}
	}
	if liveChanged {
		err := b.xray.ReplaceRules(ctx, nextLive, proposed.BalancingRule)
		if err == nil {
			err = confirmPublication(ctx, b.xray, proposed, nextLive, "vless-reality", persistGuard)
		}
		if err != nil {
			if persistGuard {
				return err
			}
			return restore(err, false)
		}
	}
	if !sameDisk && !persistGuard {
		if err := WriteConfigAtomic(masterConfigPath, next); err != nil {
			// Directory fsync may fail after a successful rename.
			return restore(err, true)
		}
	}
	if err := b.commitAssignments(ctx, in, writes); err != nil {
		return restore(err, !sameDisk)
	}
	b.checkGuard = guarded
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
		w := store.AssignmentChange{Assignment: a, ClientCountry: in.countryByEmail[a.Email], Lease: in.leases[a.NodeID]}
		rows := in.byEmail[a.Email]
		for _, prev := range rows {
			if a.Country == prev.Country {
				w.PreviousNode = prev.NodeID
				break
			}
		}
		if prev := in.base[a.Email]; prev != nil {
			if in.nodeByID[prev.NodeID] != nil && in.target(prev) == nil {
				w.FailedSource = prev.NodeID
				w.UnverifiedSource = in.withheld[prev.NodeID]
			}
		}
		writes = append(writes, w)
	}
	return writes
}

var errRoutingDrift = errors.New("routing: Xray не подтвердил применённые правила")

func hasRoutingGuard(rules []*router.RoutingRule) bool {
	return slices.ContainsFunc(rules, func(r *router.RoutingRule) bool {
		return isRoutingGuard(r.GetRuleTag())
	})
}

// Under LockRules: verify the exact publication (including live-only paths), not a new SQL read.
func confirmPublication(ctx context.Context, xc *xray.Client, snapshot *router.Config, rules []*router.RoutingRule, inbound string, persistGuard bool) error {
	err := confirmRouting(ctx, xc, rules, inbound)
	if persistGuard && errors.Is(err, errRoutingDrift) {
		// Leave the desired guard installed, but do not acknowledge a failed receipt.
		return errors.Join(err, xc.ReplaceRules(ctx, rules, snapshot.BalancingRule))
	}
	return err
}

func confirmRouting(ctx context.Context, xc *xray.Client, rules []*router.RoutingRule, inbound string) error {
	live, err := xc.ListRules(ctx)
	if err != nil {
		return err
	}
	expected := xc.ExpectedPathRules(rules)
	if len(live) != len(expected) {
		return errRoutingDrift
	}
	for i, r := range expected {
		if live[i].GetRuleTag() != r.GetRuleTag() || live[i].GetTag() != r.GetTag() {
			return errRoutingDrift
		}
	}
	drift, err := baseRouteDrift(ctx, xc, inbound, expected)
	if drift {
		return errRoutingDrift
	}
	return err
}

// ListRule omits conditions. Probe unconditional assignments and default denies too.
func baseRouteDrift(ctx context.Context, xc *xray.Client, inbound string, rules []*router.RoutingRule) (bool, error) {
	if hasRoutingGuard(rules) {
		if drift, err := guardRouteDrift(ctx, xc, inbound, rules); drift || err != nil {
			return drift, err
		}
	}
	for _, r := range rules {
		tag := r.GetRuleTag()
		entry, user := inbound, ""
		switch {
		case strings.HasPrefix(tag, "c:") && len(r.UserEmail) == 1:
			user = r.UserEmail[0]
		case strings.HasPrefix(tag, xray.ManagedAWGRulePrefix+"peer:") && len(r.UserEmail) == 1:
			entry, user = xray.ManagedAWGInboundTag, r.UserEmail[0]
		case tag == xray.ManagedAWGRulePrefix+"deny":
			entry = xray.ManagedAWGInboundTag
		case tag == "node-deny-rest" || tag == "budget-deny-rest":
		default:
			continue
		}
		route, err := xc.TestRoute(ctx, entry, user)
		if err != nil {
			return false, err
		}
		if route.GetOutboundTag() != r.GetTag() {
			return true, nil
		}
	}
	return false, nil
}

func (in *routingInputs) unprotected(rules []*router.RoutingRule) bool {
	if hasRoutingGuard(rules) {
		return false
	}
	published := make(map[string]string, len(rules))
	for _, r := range rules {
		published[r.GetRuleTag()] = r.GetTag()
	}
	for _, cl := range in.clients {
		a := in.base[cl.Email]
		if !cl.Enabled || in.target(a) != nil {
			continue
		}
		if a == nil {
			return true
		}
		if in.mode == "antifilter" {
			if published["afpd:"+cl.Email] != a.NodeID || published["afpi:"+cl.Email] != a.NodeID {
				return true
			}
		} else if published["c:"+cl.Email+":"+cl.Country] != a.NodeID {
			return true
		}
	}
	return false
}
