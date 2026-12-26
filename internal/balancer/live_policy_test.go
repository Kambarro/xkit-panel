package balancer

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/store"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestConfigurableQualityGuard(t *testing.T) {
	s, c, _ := batchFixture(t)
	b := s.BalancerSettings()
	b.SelectByQuality = true
	b.QualityGap = 8
	b.QualityConfirmations = 3
	if err := s.SetBalancerSettings(b); err != nil {
		t.Fatal(err)
	}
	batchClient(t, s, "idle", "DE", "node-de-2")
	if err := s.SetNodeQuality("node-de-2", 1, 100, 80); err != nil {
		t.Fatal(err)
	}
	for _, score := range []float64{86, 87, 88, 89, 89} {
		if err := s.SetNodeQuality("node-de-1", 1, 100, score); err != nil {
			t.Fatal(err)
		}
		c.reevaluate(t.Context())
		checkNode(t, s, "idle", "DE", "node-de-2")
	}
	if err := s.SetNodeQuality("node-de-1", 1, 100, 90); err != nil {
		t.Fatal(err)
	}
	c.reevaluate(t.Context())
	checkNode(t, s, "idle", "DE", "node-de-1")
}

func TestProbeUsesSelectedWindow(t *testing.T) {
	s := testStore(t)
	c := NewController(s, nil)
	c.SetPathProbe(func(context.Context, store.Node) (bool, bool, float64) { return true, false, 0 })
	b := s.BalancerSettings()
	b.QualityWindowHours = 1
	if err := s.SetBalancerSettings(b); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Exec(`UPDATE nodes SET enabled=(id='node-de-1'),host='127.0.0.1',port=0`); err != nil {
		t.Fatal(err)
	}
	if err := s.AddNodeSample(store.NodeSample{Ts: time.Now().Unix() - 7200, NodeID: "node-de-1", OK: true}); err != nil {
		t.Fatal(err)
	}
	c.probeAllNodes(t.Context())
	var up float64
	var fails int
	if err := s.DB().QueryRow(`SELECT uptime_pct,health_fails FROM nodes WHERE id='node-de-1'`).Scan(&up, &fails); err != nil || up != 0 || fails != 1 {
		t.Fatalf("uptime=%v fails=%d err=%v", up, fails, err)
	}
	b.QualityWindowHours = 24
	if err := s.SetBalancerSettings(b); err != nil {
		t.Fatal(err)
	}
	c.probeAllNodes(t.Context())
	if err := s.DB().QueryRow(`SELECT uptime_pct FROM nodes WHERE id='node-de-1'`).Scan(&up); err != nil || up < 33 || up > 34 {
		t.Fatalf("new window=%v err=%v", up, err)
	}
}
func TestControllerStartupKeepsLatestPolicy(t *testing.T) {
	s := testStore(t)
	c := NewController(s, nil)
	latest := s.BalancerSettings()
	latest.ReevalSec = 11
	latest.ProbeSec = 17
	latest.EnforceSec = 45
	if err := s.SetBalancerSettings(latest); err != nil {
		t.Fatal(err)
	}
	c.ApplyBalancerSettings(latest)
	noop := func(context.Context) {}
	c.startLoops(t.Context(), [3]func(context.Context){noop, noop, noop})
	defer c.Stop()
	if c.ProbeInterval != 17*time.Second || c.ReevalInterval != 11*time.Second || c.EnforceInterval != 45*time.Second {
		t.Fatalf("startup overwrote saved policy: %s %s %s", c.ProbeInterval, c.ReevalInterval, c.EnforceInterval)
	}
}
func TestControllerRestartRestoresIntervals(t *testing.T) {
	old := masterConfigPath
	masterConfigPath = t.TempDir() + "/missing.json"
	defer func() { masterConfigPath = old }()
	db := t.TempDir() + "/policy.db"
	s, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	b := s.BalancerSettings()
	b.ProbeSec = 17
	b.ReevalSec = 13
	b.EnforceSec = 45
	if err = s.SetBalancerSettings(b); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := NewController(s, nil)
	c.Start(t.Context())
	defer c.Stop()
	if s.BalancerSettings() != b || c.ProbeInterval != 17*time.Second || c.ReevalInterval != 13*time.Second || c.EnforceInterval != 45*time.Second {
		t.Fatal("saved intervals not restored after restart")
	}
}
func TestControllerReloadIntervals(t *testing.T) {
	s := testStore(t)
	c := NewController(s, nil)
	old := masterConfigPath
	masterConfigPath = t.TempDir() + "/missing.json"
	defer func() { masterConfigPath = old }()
	c.Start(t.Context())
	defer c.Stop()
	for _, k := range []string{"bal_probe_sec", "bal_reeval_sec", "bal_enforce_sec"} {
		if err := s.SetSetting(k, "12"); err != nil {
			t.Fatal(err)
		}
	}
	c.ReloadBalancerSettings()
	if c.ProbeInterval != 12*time.Second || c.ReevalInterval != 12*time.Second || c.EnforceInterval != 12*time.Second {
		t.Fatalf("still stale: %s %s %s", c.ProbeInterval, c.ReevalInterval, c.EnforceInterval)
	}
}
func TestHotTimerDoesNotPostponeOtherChecks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := &Controller{stopCh: make(chan struct{}), bal: &Balancer{}}
		bs := store.DefaultBalancerSettings()
		var counter [3]atomic.Int32
		snapshot := func() [3]int { return [3]int{int(counter[0].Load()), int(counter[1].Load()), int(counter[2].Load())} }
		f := func(i int) func(context.Context) { return func(context.Context) { counter[i].Add(1) } }
		c.startLoops(t.Context(), [3]func(context.Context){f(0), f(1), f(2)})
		defer c.Stop()
		time.Sleep(8 * time.Second)
		bs.ReevalSec = 5
		c.ApplyBalancerSettings(bs)
		time.Sleep(8 * time.Second)
		synctest.Wait()
		if n := snapshot(); n != [3]int{1, 1, 0} {
			t.Fatalf("first reset: %v", n)
		}
		bs.ProbeSec = 30
		bs.EnforceSec = 10
		c.ApplyBalancerSettings(bs)
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if n := snapshot(); n != [3]int{1, 4, 1} {
			t.Fatalf("wrong ticks: %v", n)
		}
	})
}
