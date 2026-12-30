package api

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
)

func TestDNSPathHealthRestartBusy(t *testing.T) {
	s, slot, n := dnsPathFixture(t)
	s.ctrl = balancer.NewController(s.store, nil)
	n.Health = "alive"
	slot.mu.Lock()
	defer slot.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if got := s.observeNodePath(ctx, n); got.Known || got.Skip != "dns_path_unverified" {
		t.Fatalf("busy after restart with no proof: %+v", got)
	}
}

func TestDNSPathHealthLease(t *testing.T) {
	for _, scenario := range []string{"expired", "no_inventory", "late_match", "withdrawal", "verified_failure", "busy"} {
		t.Run(scenario, func(t *testing.T) {
			s, slot, n := dnsPathFixture(t)
			n.Health = "alive"
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			answers := map[string]time.Time{slot.endpoint: time.Now().Add(time.Minute)}
			s.pathOps.resolve = func(context.Context, string, string) map[string]time.Time { return answers }
			installations := 0
			s.pathOps.install = func(context.Context, string, map[string]any) error { installations++; return nil }
			s.cascadeChecks.matches = func(context.Context, string, map[string]any, bool) (bool, error) { return true, nil }
			first := s.observeNodePath(ctx, n)
			if !first.OK || installations != 1 || first.LeaseUntil.Unix() != answers[slot.endpoint].Unix() {
				t.Fatalf("initial: %+v", first)
			}
			entry := slot.dns.entries[slot.active]
			entry.renew = time.Now().Add(-time.Second)
			answers = nil
			switch scenario {
			case "expired", "no_inventory":
				entry.until = time.Now().Add(-time.Second)
				if scenario == "no_inventory" {
					slot.paths = nodesapi.NodePaths{}
				}
			case "late_match":
				s.cascadeChecks.matches = func(context.Context, string, map[string]any, bool) (bool, error) {
					delete(slot.dns.entries, slot.active)
					return true, nil
				}
			case "withdrawal":
				answers = map[string]time.Time{"192.0.2.3": time.Now().Add(time.Minute)}
			case "verified_failure":
				s.cascadeChecks.check = func(context.Context, map[string]any, int, nodesapi.CascadeAttempt, bool) (time.Duration, error) {
					return 0, errors.New("offline")
				}
			case "busy":
				entry.until = time.Now().Add(-time.Second)
				s.cascadeChecks.snapshot = func(context.Context) ([]byte, error) { return nil, errHealthUnknown }
			}
			slot.dns.entries[slot.active] = entry
			got := s.observeNodePath(ctx, n)
			if scenario == "verified_failure" {
				if !got.Known || got.OK || got.Skip != "" {
					t.Fatalf("real failure lost: %+v", got)
				}
				return
			}
			if got.Known || got.OK || got.RTT != 0 || got.Skip != "dns_path_unverified" {
				t.Fatalf("lease unproven: %+v", got)
			}
			if scenario != "late_match" && installations != 1 {
				t.Fatal("installed unproven path")
			}
		})
	}
}
