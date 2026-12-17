package xray

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// Model one minute of 3s display ticks, with the two outbound resets for one node.
func TestActivityRPCCost(t *testing.T) {
	for _, withNode := range []bool{false, true} {
		for _, phase := range []time.Duration{0, time.Millisecond, 2 * time.Second} {
			for _, reuse := range []bool{false, true} {
				synctest.Test(t, func(t *testing.T) {
					stub := &freshnessStatsStub{}
					c := &Client{Stats: stub}
					start := time.Now()
					if _, err := c.UserTrafficCounters(t.Context()); err != nil {
						t.Fatal(err)
					}
					for i := 0; i < 20; i++ {
						if i == 0 && phase > 0 && withNode {
							nodeResets(t, c)
						}
						time.Sleep(time.Until(start.Add(phase + time.Duration(i)*3*time.Second)))
						var err error
						if reuse {
							_, _, err = c.ActivityStats(t.Context())
						} else {
							_, err = c.QueryStats(t.Context(), activityPattern, false)
						}
						if err != nil {
							t.Fatal(err)
						}
						if i == 0 && phase == 0 && withNode {
							nodeResets(t, c)
						}
					}
					want := 21
					if withNode {
						want += 2
					}
					if reuse && (!withNode || phase == 0) {
						want--
					}
					t.Logf("node=%t phase=%s reuse=%t: %d RPC/min", withNode, phase, reuse, stub.statsCalls)
					if stub.statsCalls != want {
						t.Fatalf("want %d", want)
					}
				})
			}
		}
	}
}

func nodeResets(t *testing.T, c *Client) {
	t.Helper()
	for _, dir := range []string{"uplink", "downlink"} {
		if _, err := c.QueryStats(t.Context(), "outbound>>>node>>>traffic>>>"+dir, true); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStatsQueueDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stub := &freshnessStatsStub{}
		c := &Client{Stats: stub}
		c.statsMu.Lock()
		defer c.statsMu.Unlock()
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
		defer cancel()
		if _, err := c.UserTrafficCounters(ctx); err == nil {
			t.Fatal("expected deadline")
		}
		if _, err := c.QueryStats(ctx, activityPattern, false); err == nil {
			t.Fatal("expected cancelled query")
		}
		if _, _, err := c.ActivityStats(ctx); err == nil {
			t.Fatal("expected cancelled display")
		}
		if elapsed := time.Since(start); elapsed != 40*time.Millisecond || stub.statsCalls != 0 {
			t.Fatalf("elapsed=%v RPC=%d", elapsed, stub.statsCalls)
		}
	})
}

func TestActivityRejectsExpiredWait(t *testing.T) {
	c := &Client{Stats: &freshnessStatsStub{}}
	if _, err := c.UserTrafficCounters(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := c.ActivityStats(ctx); err == nil {
		t.Fatal("served a hit after context expired")
	}
}
