package balancer

import (
	"fmt"
	"testing"
)

func TestR10RulesMissingVerifiesExpectedRule(t *testing.T) {
	const fallback = `{"type":"field","port":"0-65535","outboundTag":"direct"}`
	for _, tc := range []struct {
		name, rule string
		after      bool
	}{
		{"ads-only", `{"type":"field","ruleTag":"ads:review","user":["review"],"domain":["domain:ads.example"],"outboundTag":"direct"}`, false},
		{"wrong-target", `{"type":"field","ruleTag":"c:review:NL","user":["review"],"outboundTag":"direct"}`, false},
		{"wrong-client", `{"type":"field","ruleTag":"c:review:NL","user":["somebody-else"],"outboundTag":"node-nl-1"}`, false},
		{"wrong-tag", `{"type":"field","ruleTag":"c:other:NL","user":["review"],"outboundTag":"node-nl-1"}`, false},
		{"after-catch-all", `{"type":"field","ruleTag":"c:review:NL","user":["review"],"outboundTag":"node-nl-1"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := tc.rule + "," + fallback
			if tc.after {
				rules = fallback + "," + tc.rule
			}
			st := testStore(t)
			xc := startXrayAPI(t, fmt.Sprintf(`{"rules":[%s]}`, rules))
			c := NewController(st, xc)
			if err := st.UpsertClient(testClient("review", "NL", 2)); err != nil {
				t.Fatal(err)
			}
			if err := st.SetAssignment(storeAssignment("review", "NL", "node-nl-1")); err != nil {
				t.Fatal(err)
			}
			if !c.RulesMissing(t.Context()) {
				t.Fatal("wrong/missing assignment rule masked by unrelated tag, target, user or ordering")
			}
		})
	}
}

func TestR10RulesMissingUsesCanonicalAssignment(t *testing.T) {
	for _, country := range []string{"NL", "any", ""} {
		t.Run(country, func(t *testing.T) {
			st := testStore(t)
			if err := st.UpsertClient(testClient("review", country, 2)); err != nil {
				t.Fatal(err)
			}
			if err := st.SetAssignment(storeAssignment("review", country, "node-nl-1")); err != nil {
				t.Fatal(err)
			}
			if err := st.SetAssignment(storeAssignment("review", "DE", "node-de-1")); err != nil {
				t.Fatal(err)
			}
			routing := fmt.Sprintf(`{"rules":[{"type":"field","ruleTag":%q,"user":["review"],"outboundTag":"node-nl-1"},{"type":"field","port":"0-65535","outboundTag":"direct"}]}`, "c:review:"+country)
			xc := startXrayAPI(t, routing)
			c := NewController(st, xc)
			if c.RulesMissing(t.Context()) {
				t.Fatal("stale historical assignment counted as another required base rule")
			}
		})
	}
}

func TestR10RulesMissingLegalEmptyAndReadErrors(t *testing.T) {
	const routing = `{"rules":[{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}`
	for _, state := range []string{"disabled-client", "disabled-node", "down-node", "solo", "store-error"} {
		t.Run(state, func(t *testing.T) {
			st := testStore(t)
			xc := startXrayAPI(t, routing)
			c := NewController(st, xc)
			cl := testClient("review", "NL", 2)
			if state == "disabled-client" {
				cl.Enabled = false
			}
			if err := st.UpsertClient(cl); err != nil {
				t.Fatal(err)
			}
			if err := st.SetAssignment(storeAssignment("review", "NL", "node-nl-1")); err != nil {
				t.Fatal(err)
			}
			switch state {
			case "disabled-node":
				if _, err := st.DB().Exec(`UPDATE nodes SET enabled=0 WHERE id='node-nl-1'`); err != nil {
					t.Fatal(err)
				}
			case "down-node":
				if err := st.SetNodeHealth("node-nl-1", "down", 3); err != nil {
					t.Fatal(err)
				}
			case "solo":
				if err := st.SetRoutingMode("solo"); err != nil {
					t.Fatal(err)
				}
			case "store-error":
				if err := st.DB().Close(); err != nil {
					t.Fatal(err)
				}
			}
			wantGuard := state == "down-node" || state == "disabled-node"
			if c.RulesMissing(t.Context()) != wantGuard {
				t.Fatalf("expected guard missing only for stranded assignments: %s", state)
			}
		})
	}
}
