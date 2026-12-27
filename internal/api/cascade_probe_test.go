package api

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

// Preserve the original three-value assertions for the transport contract.
func (s *Server) probeNodePath(ctx context.Context, n store.Node) (bool, bool, float64) {
	r := s.observeNodePath(ctx, n)
	return r.Known, r.OK, r.RTT
}

func TestCascadeTwoTargets(t *testing.T) {
	for _, mode := range []string{"first", "second", "timeout", "local", "both", "cancel", "late"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				start := time.Now()
				var seen []int
				d, e := probeTargets(ctx, 1, func(c context.Context, stage nodesapi.CascadeAttempt) (time.Duration, error) {
					i := stage.Target
					if stage.Fallback != (len(seen) == 1) {
						t.Fatal("wrong fallback stage")
					}
					seen = append(seen, i)
					if mode == "cancel" {
						cancel()
						return 0, context.Canceled
					}
					if mode == "local" {
						return 0, errHealthUnknown
					}
					if mode == "timeout" || mode == "late" {
						<-c.Done()
						if mode == "late" {
							return time.Millisecond, nil
						}
						return 0, c.Err()
					}
					if mode == "both" || mode == "second" && i == 1 {
						return 0, errors.New("offline")
					}
					return 4 * time.Millisecond, nil
				})
				ok := mode == "first" || mode == "second"
				if (e == nil) != ok || ok && d != 4*time.Millisecond || !ok && d != 0 || time.Since(start) > 5*time.Second {
					t.Fatal(d, e, seen)
				}
				if (mode == "local" || mode == "cancel" || mode == "late") != errors.Is(e, errHealthUnknown) {
					t.Fatal("bad local error classification", mode, e)
				}
				if mode == "timeout" && !errors.Is(e, errHealthFailed) {
					t.Fatal("two network timeouts must count as failure", e)
				}
				if seen[0] != 1 || len(seen) > 2 || len(seen) == 2 && seen[1] != 0 || mode == "timeout" && len(seen) != 2 {
					t.Fatal(seen)
				}
			})
		})
	}
}
func TestCascadeActualLegacy(t *testing.T) {
	n := store.Node{ID: "a", Port: 443, Tunnel: "hysteria2", Host: "ssh.invalid"}
	cfg := []byte(`{"outbounds":[{"tag":"a","protocol":"hysteria","settings":{"address":"endpoint.invalid","port":443,"version":2},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"sni.invalid"}}}]}`)
	ob, e := cascadeOutbound(cfg, n)
	if e != nil {
		t.Fatal(e)
	}
	if ob["settings"].(map[string]any)["address"] != "endpoint.invalid" || ob["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)["serverName"] != "sni.invalid" {
		t.Fatal("SSH host replaced endpoint or SNI")
	}
	for _, wrong := range []store.Node{{ID: "b", Port: 443, Tunnel: n.Tunnel}, {ID: "a", Port: 443, Tunnel: "ws"}, {ID: "a", Port: 8443, Tunnel: n.Tunnel}} {
		if _, e := cascadeOutbound(cfg, wrong); e == nil {
			t.Fatal("accepted foreign outbound")
		}
	}
}
func TestCascadeLegacyActualDispatch(t *testing.T) {
	st := testStoreAPI(t)
	s := &Server{store: st}
	n := store.Node{ID: "a", Port: 443, Tunnel: "hysteria2", Host: "ssh.invalid", Enabled: true}
	if e := st.UpsertNode(n); e != nil {
		t.Fatal(e)
	}
	cfg := []byte(`{"outbounds":[{"tag":"a","protocol":"hysteria","settings":{"address":"endpoint.invalid","port":443,"version":2},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{"serverName":"sni.invalid"}}}]}`)
	live := true
	var calls []int
	s.cascadeChecks = &cascadeChecks{snapshot: func(context.Context) ([]byte, error) { return cfg, nil }, matches: func(_ context.Context, id string, ob map[string]any, dynamic bool) (bool, error) {
		return live && !dynamic && id == "a", nil
	}, check: func(_ context.Context, ob map[string]any, port int, stage nodesapi.CascadeAttempt, fresh bool) (time.Duration, error) {
		target := stage.Target
		if port != 443 || ob["settings"].(map[string]any)["address"] != "endpoint.invalid" {
			t.Fatal("wrong outbound")
		}
		calls = append(calls, target)
		if len(calls) == 1 {
			return 0, errors.New("provider failed")
		}
		return time.Millisecond, nil
	}}
	t.Run("recheck", func(t *testing.T) { testCascadeFailureRecheck(t, s, n) })
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if known, ok, d := s.probeNodePath(ctx, n); !known || !ok || d != 1 || len(calls) != 2 || calls[0] == calls[1] {
		t.Fatal(known, ok, d, calls)
	}
	s.cascadeChecks.check = func(context.Context, map[string]any, int, nodesapi.CascadeAttempt, bool) (time.Duration, error) {
		live = false
		return time.Millisecond, nil
	}
	if known, ok, d := s.probeNodePath(ctx, n); known || ok || d != 0 {
		t.Fatal("changed outbound accepted as proof", known, ok, d)
	}
	if known, ok, d := s.probeNodePath(ctx, n); !known || ok || d != 0 {
		t.Fatal("healthy copy masked drift", known, ok, d)
	}
	s.cascadeChecks.snapshot = func(context.Context) ([]byte, error) { return nil, errors.New("busy") }
	if known, ok, _ := s.probeNodePath(ctx, n); known || ok {
		t.Fatal("local error counted")
	}
}

func testCascadeFailureRecheck(t *testing.T, srv *Server, n store.Node) {
	for _, tc := range []struct {
		name        string
		want        error
		wantMatches int
	}{
		{"changed", errHealthUnknown, 2},
		{"changedAfterTimeouts", errHealthUnknown, 2},
		{"stableTimeouts", errHealthFailed, 2},
		{"cancel", errHealthUnknown, 1},
		{"lateSuccess", errHealthUnknown, 1},
		{"lateRecheck", errHealthUnknown, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				deadline, _ := ctx.Deadline()
				attempts, matches := 0, 0
				fail := func(attempt context.Context, target int) (time.Duration, error) {
					if target != attempts {
						t.Fatalf("attempt %d: unexpected target %d", attempts, target)
					}
					attempts++
					switch tc.name {
					case "changedAfterTimeouts", "stableTimeouts":
						<-attempt.Done()
						return 0, attempt.Err()
					case "cancel":
						if attempts == 2 {
							cancel()
							return 0, attempt.Err()
						}
					case "lateSuccess":
						if attempts == 2 {
							<-attempt.Done()
							return time.Millisecond, nil
						}
					}
					return 0, errors.New("offline")
				}
				h := &cascadeChecks{snapshot: srv.cascadeChecks.snapshot}
				h.matches = func(c context.Context, _ string, _ map[string]any, _ bool) (bool, error) {
					matches++
					if end, ok := c.Deadline(); !ok || !end.Equal(deadline) || c.Err() != nil || !time.Now().Before(end) {
						t.Fatal("no time left for recheck within original deadline")
					}
					if attempts == 2 {
						switch tc.name {
						case "changed", "changedAfterTimeouts":
							return false, nil
						case "lateRecheck":
							<-c.Done()
						}
					}
					return true, nil
				}
				h.check = func(c context.Context, _ map[string]any, _ int, target nodesapi.CascadeAttempt, _ bool) (time.Duration, error) {
					return fail(c, target.Target)
				}
				h.https = func(c context.Context, target nodesapi.CascadeAttempt, _ func(context.Context, string) (net.Conn, error)) (time.Duration, error) {
					return fail(c, target.Target)
				}
				s := &Server{store: srv.store, cascadeChecks: h}
				if d, _, err := s.probeLegacy(ctx, n, 0); d != 0 || !errors.Is(err, tc.want) || attempts != 2 || matches != tc.wantMatches {
					t.Fatalf("latency=%v err=%v attempts=%d matches=%d, want %v and %d matches", d, err, attempts, matches, tc.want, tc.wantMatches)
				}
			})
		})
	}
}

func TestCascadeSelectedPath(t *testing.T) {
	for _, mode := range []string{"auto", "optimal", "ipv4", "ipv6"} {
		t.Run(mode, func(t *testing.T) {
			s, slot, n := auditRoute(t, mode, "ws-tls")
			n.Enabled = true
			if err := s.store.UpsertNode(n); err != nil {
				t.Fatal(err)
			}
			s.nodePaths.Store(n.ID, slot)
			cfg := []byte(`{"outbounds":[{"tag":"audit","protocol":"vless","settings":{"address":"endpoint.invalid","port":443,"id":"test","encryption":"none"},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"sni.invalid"}}}]}`)
			checks := 0
			install := 0
			s.pathOps = &pathOperations{
				discover: func(context.Context, string, string) nodesapi.NodePaths {
					t.Fatal("unexpected discovery")
					return nodesapi.NodePaths{}
				},
				test: func(context.Context, store.Node, string) (map[string]any, time.Duration, error) {
					t.Fatal("used old single target")
					return nil, 0, nil
				},
				install: func(context.Context, string, map[string]any) error { install++; return nil },
			}
			s.cascadeChecks = &cascadeChecks{snapshot: func(context.Context) ([]byte, error) { return cfg, nil }, matches: func(_ context.Context, id string, ob map[string]any, dynamic bool) (bool, error) {
				return dynamic && id == n.ID, nil
			}, check: func(_ context.Context, ob map[string]any, port int, stage nodesapi.CascadeAttempt, fresh bool) (time.Duration, error) {
				target := stage.Target
				addr := ob["settings"].(map[string]any)["address"]
				if addr != "192.0.2.1" && addr != "2001:db8::1" {
					t.Fatal("not a selected IP")
				}
				checks++
				if target == 0 {
					return 0, errors.New("primary target down")
				}
				return 20 * time.Millisecond, nil
			}}
			ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			if known, ok, d := s.probeNodePath(ctx, n); !known || !ok || d != 20 || checks < 2 || install != 1 {
				t.Fatalf("%t %t %.2f %d %d", known, ok, d, checks, install)
			}
			t.Run("rulesBusy", func(t *testing.T) {
				// Use the real path installer with a concurrent routing writer.
				x := new(xray.Client)
				s.ctrl = balancer.NewController(s.store, x)
				s.pathOps = nil
				x.LockRules()
				released := make(chan struct{})
				time.AfterFunc(500*time.Millisecond, func() { x.UnlockRules(); close(released) })
				defer func() { <-released }()
				started := time.Now()
				res := s.observeNodePath(ctx, n)
				if res.Skip != balancer.RulesBusy || res.Known || time.Since(started) >= 450*time.Millisecond {
					t.Errorf("blocked install: %s (%s)", res.Skip, time.Since(started))
				}
			})
			s.cascadeChecks.snapshot = func(context.Context) ([]byte, error) { return nil, errors.New("local") }
			if known, ok, _ := s.probeNodePath(ctx, n); known || ok {
				t.Fatal("local error counted as tunnel result")
			}
		})
	}
}
