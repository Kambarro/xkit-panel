package balancer

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/routing"
)

func TestDNSMasterVoteChecksLatestPlan(t *testing.T) {
	st, c, _ := batchFixture(t)
	ctx := t.Context()
	if err := os.WriteFile(masterConfigPath, []byte(dnsInstallerRouting), 0600); err != nil {
		t.Fatal(err)
	}
	set := func(name string) {
		t.Helper()
		if err := st.SetAlwaysRules(routing.AlwaysRules{DirectDomains: []string{name}}); err != nil {
			t.Fatal(err)
		}
	}
	set("before.invalid")
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(masterConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if !c.DNSRoutingMatches(ctx, raw) {
		t.Fatal("published routing not recognized")
	}
	LockMasterConfig()
	defer UnlockMasterConfig()
	// The verifier may meet a sync holding rulesMu while waiting for the writer lock.
	c.xray.LockRules()
	check, stop := context.WithTimeout(ctx, 60*time.Millisecond)
	busy := c.DNSRoutingMatches(check, raw)
	stop()
	c.xray.UnlockRules()
	if busy {
		t.Fatal("accepted unverifiable plan")
	}
	set("after.invalid") // same tag and target, different match condition
	if c.DNSRoutingMatches(ctx, raw) {
		t.Fatal("would vote on stale routing")
	}
}

func TestDNSMasterCandidateFencesRouting(t *testing.T) {
	for _, marker := range []string{"worker", "pending"} {
		t.Run(marker, func(t *testing.T) {
			st, c, rpc := batchFixture(t)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx := t.Context()
			batchClient(t, st, "held", "DE", "node-de-1")
			must(c.SyncRulesChecked(ctx))
			data, err := os.ReadFile(masterConfigPath)
			must(err)
			var doc map[string]any
			must(json.Unmarshal(data, &doc))
			doc["dns"] = map[string]any{"servers": []string{"9.9.9.9"}, "queryStrategy": "UseIPv4"}
			candidate, err := json.Marshal(doc)
			must(err)
			must(os.WriteFile(masterConfigPath, candidate, 0600))
			original, err := os.Stat(masterConfigPath)
			must(err)
			intent := filepath.Join(filepath.Dir(masterConfigPath), ".xkit-dns-intent")
			if marker == "worker" {
				must(os.WriteFile(intent, []byte("interrupted"), 0600))
			} else {
				must(st.SetSetting("exit_dns_decision_v1:", "pending"))
			}
			unchanged := func() {
				t.Helper()
				got, e := os.Stat(masterConfigPath)
				must(e)
				raw, e := os.ReadFile(masterConfigPath)
				must(e)
				if !os.SameFile(original, got) || string(raw) != string(candidate) {
					t.Fatal("DNS candidate replaced")
				}
			}
			// Reapplying the same routes to a restarted core must still work even if JSON formatting differs.
			before := rpc.calls
			must(c.SyncRulesChecked(ctx))
			if rpc.calls == before {
				t.Fatal("hot recovery skipped")
			}
			unchanged()
			must(st.SetAlwaysRules(routing.AlwaysRules{DirectDomains: []string{"changed.invalid"}}))
			if err := c.SyncRulesChecked(ctx); err == nil {
				t.Fatal("published changed policy while DNS decision pending")
			}
			unchanged()
			before = rpc.calls
			c.SyncRules(ctx)
			if rpc.calls == before {
				t.Fatal("lost hot routing recovery on rollback after policy change")
			}
			unchanged()
			if _, err := c.PushAssignment(ctx, "new-user", "NL"); err == nil {
				t.Fatal("changed assignment while pending")
			}
			unchanged()
			if marker == "worker" {
				must(os.Remove(intent))
			} else {
				_, err := st.DB().Exec(`DELETE FROM settings WHERE key='exit_dns_decision_v1:'`)
				must(err)
			}
			must(c.SyncRulesChecked(ctx))
			if now, err := os.Stat(masterConfigPath); err != nil || os.SameFile(original, now) {
				t.Fatal("routing remained frozen")
			}
		})
	}
}
