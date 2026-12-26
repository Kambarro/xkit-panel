package balancer

import (
	"bytes"
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/xray"
	"os"
	"strings"
	"testing"
	"time"
)

// Do not queue diagnostics behind a writer that may be waiting on Xray itself.
func TestRouteTraceBusyWriter(t *testing.T) {
	_, xc, c, _, _, _ := baseSetup(t)
	xc.LockRules()
	done := make(chan error, 1)
	go func() { _, err := c.TraceMaster(t.Context(), "", "example.org"); done <- err }()
	select {
	case err := <-done:
		xc.UnlockRules()
		if err == nil {
			t.Fatal("expected unavailable during rule replacement")
		}
	case <-time.After(time.Second):
		xc.UnlockRules()
		<-done
		t.Fatal("trace stuck behind writer")
	}
}

func TestRouteTracePathE2E(t *testing.T) {
	st, xc, c, _, _, _ := baseSetup(t)
	ctx := t.Context()
	const email, node = "client@example.com", "node-nl-1"
	batchClient(t, st, email, "NL", node)
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.SetPathOutbound(ctx, node, map[string]any{"protocol": "freedom"}); err != nil {
		t.Fatal(err)
	}
	tag := baseRoute(t, xc, email)
	if !strings.HasPrefix(tag, "xkit-path-") {
		t.Fatal("path not switched", tag)
	}
	trace, err := c.TracePacket(ctx, email, "example.org", "tcp", 443)
	if err != nil || !trace.Snapshot || trace.Live != node || trace.Saved != node {
		t.Errorf("switched path: %+v, %v", trace, err)
	}
	pool, err := c.TracePool(ctx, "NL", trace.Live)
	if err != nil || !pool.Known || pool.Chosen == nil || pool.Chosen.ID != node || len(pool.Alternatives) == 0 || pool.Alternatives[0].ID != "node-nl-2" {
		t.Errorf("switched pool: %+v, %v", pool, err)
	}

	// Another controller switches the same node. The old binding and file
	// cannot identify this new tag, even though its prefix still matches.
	other, err := xray.Dial(xc.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := NewController(st, other).SetPathOutbound(ctx, node, map[string]any{"protocol": "freedom"}); err != nil {
		t.Fatal(err)
	}
	next := baseRoute(t, xc, email)
	if next == tag || !strings.HasPrefix(next, "xkit-path-") {
		t.Fatal("path not replaced", next)
	}
	trace, err = c.TracePacket(ctx, email, "192.0.2.1", "udp", 443)
	if err != nil || trace.Live != next || trace.Saved != node {
		t.Fatalf("unbound path: %+v, %v", trace, err)
	}
	pool, err = c.TracePool(ctx, "NL", trace.Live)
	if err != nil || pool.Chosen != nil || len(pool.Alternatives) != 0 {
		t.Fatalf("unbound pool: %+v, %v", pool, err)
	}
}

func TestRouteTraceBudgetE2E(t *testing.T) {
	st, _, c, _, path, _ := afStickySetup(t)
	ctx := t.Context()
	if err := st.SetAlwaysRules(routing.AlwaysRules{ProxyDomains: []string{"forced.ru"}, ProxyIPs: []string{"192.0.2.1/32"}, BlockDomains: []string{"deny.test"}}); err != nil {
		t.Fatal(err)
	}
	exhaustProvider(t, st)
	check := func(target, source string) {
		t.Helper()
		tr, err := c.TraceMaster(ctx, "", target)
		if err != nil || tr.Live != "blackhole" || !tr.Snapshot || tr.Saved != "blackhole" || len(tr.Steps) == 0 {
			t.Fatalf("%s: %+v, %v", target, tr, err)
		}
		if hit := tr.Steps[len(tr.Steps)-1]; !hit.Matched || hit.Source != source {
			t.Errorf("%s: %+v, want %s", target, hit, source)
		}
	}
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	check("forced.ru", "budget")
	check("192.0.2.1", "budget")
	check("youtube.com", "budget")
	check("9.9.9.9", "budget")
	check("deny.test", "owner-block")
	if err := st.SetRoutingMode("ru-direct"); err != nil {
		t.Fatal(err)
	}
	if err := c.SyncRulesChecked(ctx); err != nil {
		t.Fatal(err)
	}
	check("other.test", "budget")

	// The live blackhole alone cannot identify the rule.
	if err := os.WriteFile(path, []byte(`{"routing":{"rules":[{"ruleTag":"always-block-domain","domain":["other.test"],"outboundTag":"blackhole"}]}}`), 0600); err != nil {
		t.Fatal(err)
	}
	check("other.test", "owner-block")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	tr, err := c.TraceMaster(ctx, "", "other.test")
	if err != nil || tr.Live != "blackhole" || tr.Snapshot || tr.Saved != "" || len(tr.Steps) != 0 {
		t.Fatalf("missing snapshot: %+v, %v", tr, err)
	}
}

func TestRouteTraceMaster(t *testing.T) {
	st, c, rpc := batchFixture(t)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	ctx := t.Context()
	const email = "trace@test"
	batchClient(t, st, email, "DE", "node-de-1")
	batchClient(t, st, "other-secret@test", "DE", "node-de-2")
	must(st.SetRoutingMode("ru-direct"))
	must(st.SetAdsBlock(email, 2))
	must(st.SetAlwaysRules(routing.AlwaysRules{BlockDomains: []string{"deny.example"}, ProxyDomains: []string{"forced.ru"}, DirectIPs: []string{"192.0.2.0/24"}}))
	must(c.SyncRulesChecked(ctx))
	before, err := os.ReadFile(masterConfigPath)
	must(err)
	rpc.calls = 0
	pool, err := c.TracePool(ctx, "DE", "node-de-1")
	must(err)
	if pool.Chosen == nil || len(pool.Alternatives) == 0 || pool.Alternatives[0].ID != "node-de-2" {
		t.Fatal(pool)
	}
	must(st.SetNodeHealth("node-de-2", "down", 3))
	pool, err = c.TracePool(ctx, "DE", "node-de-1")
	must(err)
	for _, n := range pool.Alternatives {
		if n.ID == "node-de-2" || n.ID == "node-de-1" {
			t.Fatal(n)
		}
	}
	for _, entry := range [][3]string{{"sub.deny.example", "blackhole", "owner-block"}, {"forced.ru", "node-de-1", "owner-proxy"}, {"192.0.2.3", "direct", "owner-direct"}, {"mc.yandex.ru", "blackhole", "ads"}, {"plain.ru", "direct", "ru"}, {"example.org", "node-de-1", "assignment"}} {
		result, err := c.TraceMaster(ctx, email, entry[0])
		must(err)
		if result.Live != entry[1] || result.Saved != entry[1] || len(result.Steps) == 0 || result.Steps[len(result.Steps)-1].Source != entry[2] {
			t.Fatalf("%s: %+v", entry[0], result)
		}
		out, _ := json.Marshal(result)
		if strings.Contains(string(out), "other-secret") {
			t.Fatal("cross-user disclosure")
		}
	}
	for _, domain := range []string{"forced.ru", "mc.yandex.ru", "example.org"} {
		anonymous, err := c.TracePacket(ctx, "", domain, "tcp", 443)
		must(err)
		if anonymous.Live != "direct" {
			t.Fatalf("unexpected anonymous result: %s %+v", domain, anonymous)
		}
	}
	after, err := os.ReadFile(masterConfigPath)
	must(err)
	if !bytes.Equal(before, after) || rpc.calls != 0 {
		t.Fatal("trace changed routes")
	}
	checkNode(t, st, email, "DE", "node-de-1")
	must(os.WriteFile(masterConfigPath, []byte(`{"dns":{"servers":["192.0.2.53",{"address":"https://resolver.example/private?token=SECRET"}]},"routing":{"rules":[{"type":"field","network":"tcp,udp","outboundTag":"direct"}]}}`), 0600))
	res, err := c.TraceMaster(ctx, email, "forced.ru")
	must(err)
	encoded, _ := json.Marshal(res)
	if !strings.Contains(string(encoded), "192.0.2.53") || !strings.Contains(string(encoded), "resolver.example") || strings.Contains(string(encoded), "SECRET") {
		t.Fatal("dns disclosure or missing DNS", string(encoded))
	}
	if res.Live != "node-de-1" || res.Saved != "direct" {
		t.Fatal("drift hidden", res)
	}
}
