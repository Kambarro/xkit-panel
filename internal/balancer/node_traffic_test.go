package balancer

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

func TestNodeTrafficAcrossPathSwitches(t *testing.T) {
	const node = "node-nl-1"
	s := testStore(t)
	xc, port := trafficServerXray(t)
	c := NewController(s, xc)
	r09Config(t, `{"rules":[{"user":["client@example.com"],"outboundTag":"node-nl-1"}]}`)
	ctx := t.Context()
	target, closeTarget := afTargetServer(t)
	defer closeTarget()
	fetch := func() {
		t.Helper()
		vlessFetch(t, port, "127.0.0.1", target, []byte("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"))
	}
	set := func(i int) {
		t.Helper()
		settings := map[string]any{"finalRules": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.0/8"}}}}
		if i != 0 {
			settings["redirect"] = fmt.Sprintf("127.0.0.1:%d", i)
		}
		ob := map[string]any{"protocol": "freedom", "settings": settings}
		if err := c.SetPathOutbound(ctx, node, ob); err != nil {
			t.Fatal(err)
		}
	}
	fetch() // original
	set(target)
	fetch() // still has counters even after the draining handler is evicted
	for i := range 34 {
		set(10000 + i)
	}
	set(target)
	fetch()
	if err := c.SetPathOutbound(ctx, node, nil); err != nil {
		t.Fatal(err)
	}
	fetch() // original again, previous path is draining
	set(target)
	fetch() // reused path
	set(0)
	fetch() // active path

	stats, err := xc.QueryStats(ctx, "outbound>>>", false)
	if err != nil {
		t.Fatal(err)
	}
	var up, down int64
	var paths int
	for _, st := range stats {
		name := st.GetName()
		if strings.HasSuffix(name, ">>>uplink") {
			up += st.GetValue()
			if strings.HasPrefix(name, "outbound>>>xkit-path-") && st.GetValue() > 0 {
				paths++
			}
		} else if strings.HasSuffix(name, ">>>downlink") {
			down += st.GetValue()
		}
	}
	if paths != 3 || down == 0 {
		t.Fatalf("expected three physical paths: %d, down=%d", paths, down)
	}
	for tick := range 2 {
		c.collectNodeTraffic(ctx, time.Now().Unix())
		got := s.GetTrafficTotal("node", node)
		b := s.GetNodeBilling(node)
		if got == nil || got.UpBytes != up || got.DownBytes != down || b.UsedBytes != up+down {
			t.Fatalf("tick %d: total=%+v billed=%d want up/down=%d/%d", tick, got, b.UsedBytes, up, down)
		}
	}
}

// Commit a limit change after the node snapshot, before the traffic update.
type billingEditStats struct {
	statscmd.StatsServiceClient
	edit func()
}

func (s *billingEditStats) QueryStats(ctx context.Context, req *statscmd.QueryStatsRequest, opts ...grpc.CallOption) (*statscmd.QueryStatsResponse, error) {
	if s.edit != nil {
		s.edit()
		s.edit = nil
	}
	return s.StatsServiceClient.QueryStats(ctx, req, opts...)
}

func TestNodeTrafficLimitSetDuringCollection(t *testing.T) {
	const node = "node-nl-1"
	writeTestGeoFiles(t)
	r09Config(t, `{"rules":[{"port":"0-65535","outboundTag":"direct"}]}`)
	s := testStore(t)
	if _, err := s.DB().Exec(`UPDATE nodes SET enabled=0 WHERE id<>?`, node); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if err := s.ResetNodeBillingPeriod(node, now); err != nil {
		t.Fatal(err)
	}
	if err := s.AddNodeTraffic(node, (8<<30)-1); err != nil {
		t.Fatal(err)
	}
	xc, port := trafficServerXray(t)
	c := NewController(s, xc)
	target, closeTarget := afTargetServer(t)
	defer closeTarget()
	vlessFetch(t, port, "127.0.0.1", target, []byte("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"))
	xc.Stats = &billingEditStats{xc.Stats, func() {
		if err := s.SetNodeBilling(node, 10, 1, 1, 80); err != nil {
			t.Fatal(err)
		}
	}}
	c.collectNodeTraffic(t.Context(), now)
	if !s.GetNodeBilling(node).Limited() {
		t.Fatal("traffic did not cross the new threshold")
	}
	if got := baseRoute(t, xc, "client@example.com"); got != "blackhole" {
		t.Fatalf("new threshold crossed, still routed to %s", got)
	}
}
