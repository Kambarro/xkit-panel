package api

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
)

func TestAuditAWGOptimalInitialSelection(t *testing.T) {
	s, slot, n := auditRoute(t, "optimal", "awg")
	slot.active, slot.endpoint = "", ""
	s.pathOps.discover = func(context.Context, string, string) nodesapi.NodePaths { return slot.paths }
	peer := awgPathOps{
		spare: func(_ context.Context, p nodesapi.AddressPath) (time.Duration, error) {
			if p.Node == n.Host {
				return 100 * time.Millisecond, nil
			}
			return time.Millisecond, nil
		},
		explicit: func(_ context.Context, _, ip string) (time.Duration, error) {
			if ip != slot.paths.IPv6.Node {
				t.Fatal("expected faster isolated path", ip)
			}
			return time.Millisecond, nil
		},
	}
	if _, err := s.selectWithAWG(t.Context(), slot, n, "optimal", true, peer); err != nil || slot.active != "ipv6" {
		t.Fatal(err, slot.active)
	}
}

func TestAuditAWGOptimalChangedIP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, slot, n := auditRoute(t, "optimal", "awg")
		slot.paths.IPv4.Master = "192.0.2.2"
		slot.paths.IPv6.Master = "2001:db8::2"
		s.history(n, slot)
		slot.paths.IPv4.Node = "192.0.2.99"
		peer := awgPathOps{
			guarded: func(_ context.Context, _, ip string) (time.Duration, error) {
				if ip == slot.paths.IPv4.Node {
					return 0, errAWGPrimaryHealthy
				}
				if ip != n.Host {
					t.Fatal("unexpected endpoint", ip)
				}
				return time.Millisecond, nil
			},
			spare: func(context.Context, nodesapi.AddressPath) (time.Duration, error) {
				return 100 * time.Millisecond, nil
			},
			explicit: func(context.Context, string, string) (time.Duration, error) {
				t.Fatal("promoted against history of a different IP")
				return 0, nil
			},
		}
		for i := 1; i <= 3; i++ {
			time.Sleep(time.Minute)
			d, err := s.selectWithAWG(t.Context(), slot, n, "optimal", false, peer)
			if err != nil || d != time.Millisecond || slot.endpoint != n.Host || len(slot.history.IPv4.History) != 0 || len(slot.history.IPv6.History) != i {
				t.Fatal(i, err, d, slot.endpoint, slot.history)
			}
		}
	})
}

func TestAuditAWGPromotionBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, slot, n := auditRoute(t, "auto", "awg")
		slot.paths.IPv4.Master = "192.0.2.2"
		slot.paths.IPv6.Master = "2001:db8::2"
		s.history(n, slot)
		now := time.Now()
		slot.policy.Promote(now.Add(-2*time.Minute), true)
		slot.policy.Promote(now.Add(-time.Minute), true)
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		peer := awgPathOps{
			guarded: func(context.Context, string, string) (time.Duration, error) {
				return time.Millisecond, nil
			},
			spare: func(context.Context, nodesapi.AddressPath) (time.Duration, error) {
				time.Sleep(3 * time.Second) // Only 22s left after the third confirmation.
				return time.Millisecond, nil
			},
			explicit: func(context.Context, string, string) (time.Duration, error) {
				t.Fatal("promotion without rollback confirmation budget")
				return 0, nil
			},
		}
		d, err := s.selectWithAWG(ctx, slot, n, "auto", false, peer)
		if err != nil || d != time.Millisecond || slot.endpoint != n.Host || slot.active != "ipv4" {
			t.Fatal(err, d, slot.endpoint, slot.active)
		}
		if h := slot.history.IPv6.History; len(h) != 1 || !h[0].Isolated || !h[0].OK {
			t.Fatal("missing spare confirmation", h)
		}
	})
}

func TestAuditAWGPromotionRollback(t *testing.T) {
	for _, outcome := range []string{"unknown", "reconfirmed", "restored", "promoted"} {
		t.Run(outcome, func(t *testing.T) {
			s, slot, n := auditRoute(t, "auto", "awg")
			slot.paths.IPv4.Master = "192.0.2.2"
			slot.paths.IPv6.Master = "2001:db8::2"
			slot.paths.IPv4.Node = "192.0.2.99"
			slot.lastErr = "prior failure"
			s.history(n, slot)
			now := time.Now()
			slot.policy.Promote(now.Add(-2*time.Minute), true)
			slot.policy.Promote(now.Add(-time.Minute), true)
			checks, promotions, probes := 0, 0, 0
			rollback := errors.New("failed to restore endpoint")
			peer := awgPathOps{
				guarded: func(_ context.Context, _, ip string) (time.Duration, error) {
					if ip == slot.paths.IPv4.Node && checks == 0 {
						return 0, errAWGPrimaryHealthy
					}
					if ip != n.Host {
						t.Fatal("wrong endpoint", ip)
					}
					checks++
					if checks > 1 && outcome == "unknown" {
						return 0, errors.New("offline")
					}
					return time.Duration(checks) * time.Millisecond, nil
				},
				spare: func(context.Context, nodesapi.AddressPath) (time.Duration, error) {
					probes++
					return time.Millisecond, nil
				},
				explicit: func(_ context.Context, _, ip string) (time.Duration, error) {
					if ip != slot.paths.IPv6.Node || probes != 1 {
						t.Fatal("unconfirmed promotion", ip)
					}
					promotions++
					if outcome == "promoted" {
						return time.Millisecond, nil
					}
					var restoreErr error
					if outcome != "restored" {
						restoreErr = rollback
					}
					return 0, awgSwitchFailure(errors.New("probe failed"), restoreErr)
				},
			}
			d, err := s.selectWithAWG(t.Context(), slot, n, "auto", false, peer)
			if promotions != 1 {
				t.Fatal("promotions", promotions)
			}
			if outcome == "promoted" {
				if err != nil || slot.active != "ipv6" || slot.endpoint != slot.paths.IPv6.Node {
					t.Fatal(err, slot.active, slot.endpoint)
				}
				return
			}
			if slot.active != "ipv4" || slot.endpoint != n.Host {
				t.Fatal(slot.active, slot.endpoint)
			}
			if outcome == "unknown" {
				if err == nil || slot.lastErr == "" || checks != 2 {
					t.Fatal("unconfirmed path reported healthy", err, checks, slot.lastErr)
				}
				return
			}
			want := 1
			if outcome == "reconfirmed" {
				want = 2
			}
			if err != nil || checks != want || d != time.Duration(want)*time.Millisecond {
				t.Fatal(err, checks, d)
			}
		})
	}
}
