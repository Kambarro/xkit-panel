package balancer

import (
	"bytes"
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/routing"
	"os"
	"strings"
	"testing"
)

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
