package balancer

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/store"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestProbeExpiredChild(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := new(Controller)
		for _, success := range []bool{true, false} {
			c.SetPathProbe(func(ctx context.Context, _ store.Node) (bool, bool, float64) {
				<-ctx.Done()
				return true, success, 1
			})
			r := c.probeOne(t.Context(), store.Node{}, false, 1)
			if r.known == success || r.ok || r.latency != 0 {
				t.Fatalf("success=%t after deadline: known=%t ok=%t latency=%v", success, r.known, r.ok, r.latency)
			}
		}
	})
}

func TestProbeBoundedAndSingleFlight(t *testing.T) {
	s := testStore(t)
	c := NewController(s, nil)
	if err := s.UpsertNode(store.Node{ID: "node-de-extra", Name: "Extra", Country: "DE", CountryCode: 1, Host: "extra.test", Tunnel: "reality", Health: "alive", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	nodes := c.allNodes()
	for i, n := range nodes {
		if err := s.UpsertAWGCascade(store.AWGCascade{NodeID: n.ID, Enabled: true, Port: 22000 + i}); err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	seen := map[string]int{}
	entered := make(chan string, 16)
	release := make(chan struct{})
	done := make(chan struct{})
	c.ProbeAWG = func(_ context.Context, id string) (bool, float64) {
		mu.Lock()
		seen[id]++
		mu.Unlock()
		entered <- id
		<-release
		return true, 10
	}
	go func() { defer close(done); c.probeAllNodes(t.Context()) }()
	for range 2 {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			close(release)
			<-done
			t.Fatal("one slow node blocks independent probes")
		}
	}
	other := make(chan struct{})
	go func() { defer close(other); c.probeAllNodes(t.Context()) }()
	select {
	case <-other:
	case <-time.After(time.Second):
		t.Error("overlapping tick started a duplicate probe")
	}
	if len(entered) > 0 {
		t.Error("exceeded two concurrent probes")
	}
	close(release)
	<-done
	<-other
	for _, n := range nodes {
		if seen[n.ID] != 1 || c.samples[n.ID] != 1 {
			t.Errorf("%s: probes=%d samples=%d", n.ID, seen[n.ID], c.samples[n.ID])
		}
	}
}
func TestCancelledProbeIsNotFailure(t *testing.T) {
	s := testStore(t)
	c := NewController(s, nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c.probeAllNodes(ctx)
	if len(c.samples) != 0 {
		t.Fatal("cancelled probe recorded")
	}
}
