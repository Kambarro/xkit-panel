package balancer

import (
	"fmt"
	"github.com/kambarro/xkit-panel/internal/store"
	routercmd "github.com/xtls/xray-core/app/router/command"
	xnet "github.com/xtls/xray-core/common/net"
	"os"
	"testing"
	"time"
)

// Opt in: real SQLite and loopback Xray routing. Only the online roster is synthetic.
func TestRoutingScale(t *testing.T) {
	if os.Getenv("XKIT_SCALE_TEST") != "1" {
		t.Skip("set XKIT_SCALE_TEST=1")
	}
	for _, n := range []int{10, 50, 100, 500, 1000} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s, c, rpc := batchFixture(t)
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(s.SetRoutingMode("ru-direct"))
			users := make([]string, n)
			for i := range users {
				email := fmt.Sprintf("load-%04d@test", i)
				users[i] = email
				cl := testClient(email, "DE", 1)
				cl.UUID = fmt.Sprintf("b831381d-6324-4d53-ad4f-%012d", i)
				must(s.UpsertClient(cl))
				must(s.SetAssignment(storeAssignment(email, "DE", "node-de-1")))
				must(s.SetAdsBlock(email, i%3))
			}
			online := users
			c.xray.Stats = batchStats{read: func() ([]string, error) { return online, nil }}
			start := time.Now()
			must(c.SyncRulesChecked(ctx))
			syncTime := time.Since(start)
			rpc.calls = 0
			start = time.Now()
			if c.RulesMissing(ctx) {
				t.Fatal("false drift")
			}
			audit := time.Since(start)
			must(s.SetNodeHealth("node-de-1", "down", 3))
			start = time.Now()
			moved, err := c.bal.FailoverNode(ctx, "node-de-1", nil)
			must(err)
			elapsed := time.Since(start)
			if moved != n || rpc.calls != 1 {
				t.Fatalf("moved=%d rpc=%d", moved, rpc.calls)
			}
			repeat, err := c.bal.FailoverNode(ctx, "node-de-1", nil)
			must(err)
			if repeat != 0 || rpc.calls != 1 {
				t.Fatal("duplicate migration")
			}
			must(s.SetNodeHealth("node-de-1", "alive", 0))
			c.reevaluate(ctx)
			for _, u := range users {
				checkNode(t, s, u, "DE", "node-de-2")
				if got := baseRoute(t, c.xray, u); got != "node-de-2" {
					t.Fatalf("%s: %s", u, got)
				}
			}
			if rpc.calls != 1 {
				t.Fatalf("recovery rewrites=%d", rpc.calls-1)
			}
			online = nil
			c.reevaluate(ctx)
			off := rpc.calls
			c.reevaluate(ctx)
			if off != rpc.calls {
				t.Fatal("unstable offline assignments")
			}
			online = users
			c.reevaluate(ctx)
			if c.RulesMissing(ctx) {
				t.Fatal("drift after reconnect")
			}
			if rpc.calls != off {
				t.Fatal("reconnect rewrote stable assignments")
			}
			// Restart from persisted SQLite into a fresh Xray without user rules.
			var path string
			must(s.DB().QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&path))
			if path == "" {
				t.Fatal("no SQLite path")
			}
			must(s.Close())
			db, err := store.Open(path)
			must(err)
			defer db.Close()
			xc := startXrayAPI(t, `{"rules":[{"type":"field","port":"0-65535","outboundTag":"direct"}]}`)
			fresh := NewController(db, xc)
			if !fresh.RulesMissing(ctx) {
				t.Fatal("empty Xray not detected")
			}
			must(fresh.SyncRulesChecked(ctx))
			if fresh.RulesMissing(ctx) {
				t.Fatal("drift after restart")
			}
			for i, u := range users {
				a, e := db.GetAssignment(u, "DE")
				must(e)
				if a == nil || a.NodeID != "node-de-1" {
					t.Fatalf("offline rebalance %s %+v", u, a)
				}
				for _, probe := range []struct {
					name  string
					level int
				}{{"ads.example.invalid", 1}, {"mc.yandex.ru", 2}, {"plain.example", 3}} {
					want := a.NodeID
					// In ru-direct the unfiltered .ru tracker follows the domestic route.
					if probe.name == "mc.yandex.ru" {
						want = "direct"
					}
					if i%3 >= probe.level {
						want = "blackhole"
					}
					r, e := xc.TestRoutingContext(ctx, &routercmd.RoutingContext{InboundTag: "vless-reality", User: u, TargetDomain: probe.name, TargetPort: 443, Network: xnet.Network_TCP})
					must(e)
					if r.GetOutboundTag() != want {
						t.Fatalf("%s %s got %s want %s", u, probe.name, r.GetOutboundTag(), want)
					}
				}
			}
			t.Logf("clients=%d sync=%s audit=%s failover=%s moved=%d writes including roster changes=%d", n, syncTime, audit, elapsed, moved, rpc.calls)
		})
	}
}
