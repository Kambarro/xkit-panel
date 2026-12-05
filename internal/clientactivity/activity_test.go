package clientactivity

import (
	"errors"
	"testing"
	"time"

	statscmd "github.com/xtls/xray-core/app/stats/command"
)

func TestActivityTracksGrowthAndExpiryWithoutInferringDisconnect(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	var a Tracker
	point := func(n int64) []*statscmd.Stat {
		return []*statscmd.Stat{{Name: "user>>>alice>>>traffic>>>uplink", Value: n}}
	}
	assert := func(at time.Time, who, want string, last int64) {
		t.Helper()
		if got := a.Snapshot(at).ForClient(who, true); string(got.State) != want || got.LastActiveAt != last {
			t.Fatalf("%s: %+v, want %s at %d", who, got, want, last)
		}
	}
	a.Observe(start, point(1_000), nil)
	assert(start, "alice", "unknown", 0)
	a.Observe(start.Add(3*time.Second), point(1_010), nil)
	last := start.Unix() + 3
	assert(start.Add(3*time.Second), "alice", "active", last)
	for i := 6; i <= 603; i += 3 {
		a.Observe(start.Add(time.Duration(i)*time.Second), point(1_010), nil)
	}
	// Verify thresholds with independent snapshots taken on a fresh timeline.
	assert(start.Add(603*time.Second), "alice", "idle", last)
	assert(start.Add(603*time.Second), "missing", "unknown", 0)
	if got := a.Snapshot(start.Add(603*time.Second)).ForClient("alice", false); got.State != "disabled" {
		t.Fatalf("disabled client: %+v", got)
	}
}

func TestActivityThresholdsAndStaleSamples(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	for _, tt := range []struct {
		age, delay time.Duration
		want       string
	}{{9 * time.Second, 2 * time.Second, "active"}, {10 * time.Second, 1 * time.Second, "recent"}, {599 * time.Second, 1 * time.Second, "recent"}, {600 * time.Second, 1 * time.Second, "idle"}, {600 * time.Second, 11 * time.Second, "unknown"}} {
		var a Tracker
		stats := []*statscmd.Stat{{Name: "user>>>alice>>>traffic>>>downlink", Value: 1}}
		a.Observe(start.Add(-3*time.Second), stats, nil)
		stats[0].Value++
		a.Observe(start, stats, nil)
		for at := 3 * time.Second; at < tt.age-tt.delay; at += 3 * time.Second {
			a.Observe(start.Add(at), stats, nil)
		}
		a.Observe(start.Add(tt.age-tt.delay), stats, nil)
		if got := a.Snapshot(start.Add(tt.age)).ForClient("alice", true); got.State != tt.want {
			t.Fatalf("age %v: got %s want %s", tt.age, got.State, tt.want)
		}
	}
}

func TestCounterResetAndPollingFailureAreNotNewTraffic(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	var a Tracker
	observe := func(seconds int, value int64, err error) time.Time {
		at := start.Add(time.Duration(seconds) * time.Second)
		a.Observe(at, []*statscmd.Stat{{Name: "user>>>alice>>>traffic>>>uplink", Value: value}, {Name: "outbound>>>node>>>traffic>>>uplink", Value: value}}, err)
		return at
	}
	observe(0, 9_000, nil)
	at := observe(3, 10, nil)
	if got := a.Snapshot(at).ForClient("alice", true); got.State != Unknown || got.LastActiveAt != 0 {
		t.Fatalf("reset counted as activity: %+v", got)
	}
	observe(6, 20, nil)
	at = observe(9, 20, errors.New("stats unavailable"))
	if got := a.Snapshot(at).ForClient("alice", true); got.State != Unknown || got.LastActiveAt != start.Unix()+6 {
		t.Fatalf("polling error lost timestamp or fabricated state: %+v", got)
	}
	at = observe(12, 100, nil)
	if got := a.Snapshot(at).ForClient("alice", true); got.LastActiveAt != start.Unix()+6 {
		t.Fatalf("traffic observed across a blind interval: %+v", got)
	}
	if got := a.Snapshot(at).ForClient("node", true); got.State != Unknown {
		t.Fatalf("outbound counter treated as client: %+v", got)
	}
}

func TestMissingClientCounterDoesNotBridgeBlindInterval(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	var a Tracker
	reading := func(value int64) []*statscmd.Stat {
		return []*statscmd.Stat{{Name: "user>>>alice>>>traffic>>>uplink", Value: value}}
	}
	a.Observe(start, reading(100), nil)
	a.Observe(start.Add(3*time.Second), nil, nil)
	at := start.Add(6*time.Second)
	a.Observe(at, reading(900), nil)
	if got := a.Snapshot(at).ForClient("alice", true); got.State != Unknown || got.LastActiveAt != 0 {
		t.Fatalf("returned counter was not baselined: %+v", got)
	}
}
