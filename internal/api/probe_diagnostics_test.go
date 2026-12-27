package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

func TestProbeDiagnosticsBothViews(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: "observe", Host: "node.invalid", Port: 443, Tunnel: "hysteria2", Health: "down", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	s := NewServer(st, nil, "test", "example.invalid")
	s.SetController(balancer.NewController(st, nil))
	for _, path := range []string{"/api/nodes", "/api/dashboard"} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", path, nil)
		if path == "/api/nodes" {
			s.nodes(w, r)
		} else {
			s.dashboard(w, r)
		}
		var rows []map[string]any
		if path == "/api/dashboard" {
			var v struct {
				Nodes []map[string]any `json:"nodes"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
				t.Fatal(err)
			}
			rows = v.Nodes
		} else if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
			t.Fatal(err)
		}
		if len(rows) != 1 || rows[0]["probe_recovery"] != float64(0) {
			t.Fatalf("%s: missing recovery status", path)
		}
	}
}
func TestSurveyKeepsProbeAndApplyReceipt(t *testing.T) {
	s := &Server{}
	const id = "probe-during-survey"
	applyJobsMu.Lock()
	previous := &applyJob{nodeID: id, kind: "transport", jobID: "completed", done: true}
	applyJobs[id] = previous
	applyJobsMu.Unlock()
	defer func() { applyJobsMu.Lock(); delete(applyJobs, id); applyJobsMu.Unlock() }()
	release := s.reserveSurvey(id)
	if release == nil {
		t.Fatal("comparison refused")
	}
	defer release()
	if state, _, _, _ := applyJobStatus(id); state == "pending" || lookupApplyJob(id) != previous {
		t.Fatal("comparison paused health controller or hid last apply receipt")
	}
	if _, started := s.startApplyJob(id, "node_path", func() error { return nil }); started {
		t.Fatal("conflicting apply started")
	}
}

func TestProbeReasons(t *testing.T) {
	st := testStoreAPI(t)
	s := &Server{store: st}
	n := store.Node{ID: "observe", Host: "node.invalid", Port: 443, Tunnel: "hysteria2", Health: "down", Enabled: true}
	if e := st.UpsertNode(n); e != nil {
		t.Fatal(e)
	}
	addr := "a.invalid"
	var matchErr error
	calls := 0
	s.cascadeChecks = &cascadeChecks{snapshot: func(context.Context) ([]byte, error) {
		return []byte(`{"outbounds":[{"tag":"observe","protocol":"hysteria","settings":{"address":"` + addr + `","port":443,"version":2},"streamSettings":{"network":"hysteria","security":"tls"}}]}`), nil
	}, matches: func(context.Context, string, map[string]any, bool) (bool, error) { return true, matchErr }, check: func(context.Context, map[string]any, int, nodesapi.CascadeAttempt, bool) (time.Duration, error) {
		calls++
		return time.Millisecond, nil
	}}
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	for cause, want := range map[error]string{xray.ErrRulesBusy: balancer.RulesBusy, xray.ErrCascadeChanged: balancer.PathChanged, errors.New("offline API"): balancer.CheckUnavailable} {
		matchErr = cause
		obs := s.observeNodePath(ctx, n)
		if obs.Known || obs.Skip != want || obs.RTT != 0 || calls != 0 {
			t.Errorf("want %s, got %s (%d calls)", want, obs.Skip, calls)
		}
	}
	matchErr = nil
	first := s.observeNodePath(ctx, n)
	addr = "b.invalid"
	second := s.observeNodePath(ctx, n)
	if !first.OK || !second.OK || calls != 2 || first.Route == second.Route {
		t.Fatal("outbound changed under same node ID")
	}
}

func TestProbeVerifiedTimeoutsSurviveLocalDelay(t *testing.T) {
	st := testStoreAPI(t)
	n := store.Node{ID: "timeout", Host: "node.invalid", Port: 443, Tunnel: "hysteria2", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	attempts, matches := 0, 0
	s := &Server{store: st, cascadeChecks: &cascadeChecks{
		snapshot: func(context.Context) ([]byte, error) {
			return []byte(`{"outbounds":[{"tag":"timeout","protocol":"hysteria","settings":{"address":"node.invalid","port":443,"version":2},"streamSettings":{"network":"hysteria","security":"tls"}}]}`), nil
		},
		check: func(ctx context.Context, _ map[string]any, _ int, _ nodesapi.CascadeAttempt, _ bool) (time.Duration, error) {
			attempts++
			<-ctx.Done()
			return 0, ctx.Err()
		},
		matches: func(ctx context.Context, _ string, _ map[string]any, _ bool) (bool, error) {
			matches++
			if matches == 2 {
				// Only the local job lookup, not the outbound recheck, runs late.
				applyJobsMu.Lock()
				context.AfterFunc(ctx, applyJobsMu.Unlock)
			}
			return true, ctx.Err()
		},
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	got := s.observeNodePath(ctx, n)
	if attempts != 2 || matches != 2 || ctx.Err() != context.DeadlineExceeded || !got.Known || got.OK || got.RTT != 0 || got.Skip != "" {
		t.Fatalf("attempts=%d matches=%d ctx=%v observation=%+v", attempts, matches, ctx.Err(), got)
	}
}

func TestProbeExpiredPreflight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		h := cascadeChecks{matches: func(context.Context, string, map[string]any, bool) (bool, error) {
			<-ctx.Done()
			return false, nil
		}}
		_, err := h.probeRunning(ctx, "node", nil, func(context.Context) (time.Duration, error) {
			t.Fatal("probe started after expired preflight")
			return 0, nil
		})
		if !errors.Is(err, errHealthUnknown) {
			t.Fatalf("late preflight counted as failure: %v", err)
		}
	})
}

func TestProbeExpiredVerification(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		matches := 0
		h := cascadeChecks{matches: func(context.Context, string, map[string]any, bool) (bool, error) {
			matches++
			return true, nil
		}}
		_, err := h.probeRunning(ctx, "node", nil, func(context.Context) (time.Duration, error) {
			<-ctx.Done()
			return 0, errHealthFailed
		})
		if matches != 1 || !errors.Is(err, errHealthUnknown) {
			t.Fatalf("recheck started without budget: matches=%d err=%v", matches, err)
		}
	})
}

func TestProbeBusyRecheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
		defer stop()
		count := 0
		h := cascadeChecks{matches: func(context.Context, string, map[string]any, bool) (bool, error) {
			count++
			if count == 2 {
				return false, xray.ErrRulesBusy
			}
			return true, nil
		}}
		d, err := h.probeRunning(ctx, "node", nil, func(context.Context) (time.Duration, error) { return time.Millisecond, nil })
		if count != 2 || d != 0 || !errors.Is(err, xray.ErrRulesBusy) || !errors.Is(err, errHealthUnknown) {
			t.Fatal("busy recheck incorrectly credited")
		}
	})
}
