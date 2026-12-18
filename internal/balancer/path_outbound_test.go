package balancer

import (
	"context"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/xray"
	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
	cmd "github.com/xtls/xray-core/app/router/command"
	"google.golang.org/grpc"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// Simulate a lost response and an unreachable compensating RPC.
type lostPathReply struct {
	cmd.RoutingServiceClient
	calls int
}

func (l *lostPathReply) AddRule(ctx context.Context, in *cmd.AddRuleRequest, opts ...grpc.CallOption) (*cmd.AddRuleResponse, error) {
	l.calls++
	if l.calls == 1 {
		if _, e := l.RoutingServiceClient.AddRule(ctx, in, opts...); e != nil {
			return nil, e
		}
	}
	return nil, context.DeadlineExceeded
}

func TestPathAssignment(t *testing.T) {
	writeTestGeoFiles(t)
	st := testStore(t)
	const routing = `{"rules":[{"inboundTag":["api-in"],"ruleTag":"api","outboundTag":"api"},{"port":"0-65535","outboundTag":"direct"}]}`
	r09Config(t, routing)
	xc := startXrayAPI(t, routing)
	c := NewController(st, xc)
	ctx := t.Context()
	const email = "path@example.test"
	const node = "node-nl-1"
	if err := st.UpsertClient(testClient(email, "NL", 2)); err != nil {
		t.Fatal(err)
	}
	if err := c.SetPathOutbound(ctx, node, map[string]any{"protocol": "freedom"}); err != nil {
		t.Fatal(err)
	}
	a, err := c.bal.Assign(ctx, email, "NL", map[string]NodeLoad{})
	if err != nil || a.NodeID != node {
		t.Fatal(err, a)
	}
	check := func() {
		t.Helper()
		r, err := xc.TestRoute(ctx, c.InboundTag, email)
		if err != nil || !strings.HasPrefix(r.GetOutboundTag(), "xkit-path-") || c.RulesMissing(ctx) {
			t.Fatal("wrong live assignment or drift", err, r)
		}
		data, err := os.ReadFile(masterConfigPath)
		if err != nil || strings.Contains(string(data), "xkit-path-") || !strings.Contains(string(data), node) {
			t.Fatal("disk assignment", err)
		}
	}
	check()
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	check()
	if err := c.SetPathOutbound(ctx, node, nil); err != nil {
		t.Fatal(err)
	}
	r, err := xc.TestRoute(ctx, c.InboundTag, email)
	if err != nil || r.GetOutboundTag() != node || c.RulesMissing(ctx) {
		t.Fatal(err, r)
	}
}

func TestPathOutbound(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	listen := func(addr string) net.Listener {
		l, e := net.Listen("tcp", addr)
		if e != nil {
			if addr == "[::1]:0" {
				t.Skipf("no IPv6 loopback: %v", e)
			}
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		return l
	}
	echo := func(addr string, mark byte) string {
		l := listen(addr)
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					var b [1]byte
					for {
						if _, err := io.ReadFull(c, b[:]); err != nil {
							return
						}
						if _, err := c.Write([]byte{mark}); err != nil {
							return
						}
					}
				}()
			}
		}()
		return l.Addr().String()
	}
	v4 := echo("127.0.0.1:0", 4)
	v6 := echo("[::1]:0", 6)
	port := func() int { l := listen("127.0.0.1:0"); defer l.Close(); return l.Addr().(*net.TCPAddr).Port }
	api := port()
	in := port()
	for in == api {
		in = port()
	}
	cfg := fmt.Sprintf(`{"log":{"loglevel":"error"},"api":{"tag":"api","listen":"127.0.0.1:%d","services":["HandlerService","RoutingService"]},"inbounds":[{"tag":"in","listen":"127.0.0.1","port":%d,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1","port":1}}],"outbounds":[{"protocol":"freedom","tag":"node-test","settings":{"redirect":%q}},{"protocol":"blackhole","tag":"deny"}],"routing":{"rules":[{"ruleTag":"keep","inboundTag":["other"],"outboundTag":"deny"},{"ruleTag":"test","inboundTag":["in"],"outboundTag":"node-test"}]}}`, api, in, v4)
	old := masterConfigPath
	masterConfigPath = t.TempDir() + "/config.json"
	defer func() { masterConfigPath = old }()
	if err := os.WriteFile(masterConfigPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	var xc *xray.Client
	ctrl := &Controller{}
	ob := map[string]any{"tag": "ignore", "protocol": "freedom", "settings": map[string]any{"redirect": v6}}
	if !t.Run("beforeRestart", func(t *testing.T) {
		first := startXrayAPIWithConfig(t, cfg)
		var err error
		xc, err = xray.Dial(first.Addr())
		if err != nil {
			t.Fatal(err)
		}
		ctrl.xray = xc
		if err := ctrl.SetPathOutbound(ctx, "node-test", ob); err != nil {
			t.Fatal(err)
		}
	}) {
		return
	}
	offline, cancelOffline := context.WithTimeout(ctx, 150*time.Millisecond)
	if err := ctrl.SetPathOutbound(offline, "node-test", ob); err == nil {
		t.Fatal("accepted offline core")
	}
	cancelOffline()
	startXrayAPIWithConfig(t, cfg)
	defer xc.Close()
	check := func(c net.Conn, want byte) net.Conn {
		t.Helper()
		if c == nil {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", in), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			c = conn
			t.Cleanup(func() { c.Close() })
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte{1}); err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != want {
			t.Fatalf("read %v, want %d: %v", b, want, err)
		}
		return c
	}
	original := check(nil, 4)
	set := func(o map[string]any) {
		t.Helper()
		if err := ctrl.SetPathOutbound(ctx, "node-test", o); err != nil {
			t.Fatal(err)
		}
	}
	set(ob)
	alt := check(nil, 6)
	check(original, 4)
	route, err := xc.TestRoute(ctx, "in", "")
	if err != nil || route.GetOutboundTag() == "node-test" || ob["tag"] != "ignore" {
		t.Fatal(err, route)
	}
	if err := ctrl.SetPathOutbound(ctx, "node-test", map[string]any{"protocol": "invalid"}); err == nil {
		t.Fatal("accepted invalid outbound")
	}
	check(nil, 6)
	snap, err := readRoutingSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	xc.LockRules()
	err = xc.ReplaceRules(ctx, snap.Rule, snap.BalancingRule)
	xc.UnlockRules()
	if err != nil {
		t.Fatal(err)
	}
	check(nil, 6)
	set(nil)
	check(nil, 4)
	check(alt, 6)
	set(ob)
	r, err := xc.TestRoute(ctx, "in", "")
	if err != nil || r.GetOutboundTag() != route.GetOutboundTag() {
		t.Fatal("not reused", err, r)
	}
	set(nil)
	svc := xc.Routing
	lost := &lostPathReply{RoutingServiceClient: svc}
	xc.Routing = lost
	if err := ctrl.SetPathOutbound(ctx, "node-test", ob); err == nil || lost.calls != 2 {
		t.Fatal(err, lost.calls)
	}
	xc.Routing = svc
	check(nil, 6)
	set(nil)
	check(nil, 4)
	r, err = xc.TestRoute(ctx, "other", "")
	if err != nil || r.GetOutboundTag() != "deny" {
		t.Fatal(err, r)
	}
	for i := range 40 {
		set(map[string]any{"protocol": "freedom", "settings": map[string]any{"redirect": fmt.Sprintf("127.0.0.1:%d", 10000+i)}})
	}
	set(nil)
	handlers, err := xc.Handler.ListOutbounds(ctx, &proxycmd.ListOutboundsRequest{})
	if err != nil || len(handlers.GetOutbounds()) > 34 {
		t.Fatal("unbounded handlers", err, len(handlers.GetOutbounds()))
	}
	if data, e := os.ReadFile(masterConfigPath); e != nil || string(data) != cfg {
		t.Fatal("disk changed", e)
	}
}
