package balancer

import "testing"

func TestRulesMissingCheckedRouteError(t *testing.T) {
	st := testStore(t)
	// ListRule returns the expected tag and target, but TestRoute has no match.
	xc := startXrayAPI(t, `{"rules":[{"type":"field","ruleTag":"c:review:NL","user":["other"],"outboundTag":"node-nl-1"}]}`)
	c := NewController(st, xc)
	if err := st.UpsertClient(testClient("review", "NL", 2)); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAssignment(storeAssignment("review", "NL", "node-nl-1")); err != nil {
		t.Fatal(err)
	}
	if missing, err := c.RulesMissingChecked(t.Context()); err == nil || missing {
		t.Fatalf("failed probe should be unknown, got missing=%v err=%v", missing, err)
	}
	if c.RulesMissing(t.Context()) {
		t.Fatal("failed probe must not trigger repair")
	}
}
