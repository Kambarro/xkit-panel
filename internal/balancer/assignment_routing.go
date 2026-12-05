package balancer

import (
	"context"
	"fmt"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// applyAssignment replaces the ordered set; a transport error is never a reason
// to remove a working rule. rulesMu also serializes controller/survey writers.
func (b *Balancer) applyAssignment(ctx context.Context, a store.Assignment) error {
	if b.xray == nil {
		return fmt.Errorf("assign: Xray unavailable")
	}
	b.xray.LockRules()
	defer b.xray.UnlockRules()
	in, err := loadRoutingInputs(b.store)
	if err != nil {
		return err
	}
	previous, _, err := in.userRules(nil)
	if err != nil {
		return err
	}
	proposed, _, err := in.userRules(&a)
	if err != nil {
		return err
	}
	snapshot, err := readRoutingSnapshot()
	if err != nil {
		return err
	}
	oldRules := MergeSurveyRules(rebuildRules(snapshot.Rule, previous))
	newRules := MergeSurveyRules(rebuildRules(snapshot.Rule, proposed))
	restore := func(cause error) error {
		// The failed caller context may already be cancelled; compensation is bounded separately.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := b.xray.ReplaceRules(rctx, oldRules, snapshot.BalancingRule); err != nil {
			msg := fmt.Sprintf("assign failed: %v; restore previous routing failed: %v", cause, err)
			_ = b.store.AddEvent("routing", "error", msg, "{}")
			return fmt.Errorf("%s", msg)
		}
		return cause
	}
	if err := b.xray.ReplaceRules(ctx, newRules, snapshot.BalancingRule); err != nil {
		return restore(err)
	}
	if err := b.store.SetAssignment(a); err != nil {
		return restore(fmt.Errorf("save assignment: %w", err))
	}
	return nil
}
