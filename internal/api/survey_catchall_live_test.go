package api

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/xray"
	routercmd "github.com/xtls/xray-core/app/router/command"
	xnet "github.com/xtls/xray-core/common/net"
)

// Exercise the real insertSurveyRule and real Xray router; no master files, SSH or benchmark traffic.
func TestSurveyNetworkCatchAllLiveRoute(t *testing.T) {
	for _, fallback := range []string{`"network":"tcp,udp"`, `"port":"0-65535"`} {
		t.Run(fallback, func(t *testing.T) {
			routing := fmt.Sprintf(`{"rules":[{"type":"field","ruleTag":"api","inboundTag":["api-in"],"outboundTag":"api"},{"type":"field","ruleTag":"keep-user","user":["keep"],"outboundTag":"direct"},{"type":"field","ruleTag":"fallback",%s,"outboundTag":"direct"}]}`, fallback)
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(`{"routing":`+routing+`}`), 0600); err != nil {
				t.Fatal(err)
			}
			old := masterConfigPath
			masterConfigPath = path
			t.Cleanup(func() { masterConfigPath = old })
			xc := startTestXray(t)
			srv := NewServer(testStoreAPI(t), xc, "test", "test.local")
			parsed, err := xray.ParseRoutingConfig(routing)
			if err != nil {
				t.Fatal(err)
			}
			if err := xc.ReplaceRules(t.Context(), parsed.Rule, parsed.BalancingRule); err != nil {
				t.Fatal(err)
			}
			for _, id := range []string{"A", "B"} {
				ruleTag, inbound := "survey:catchall-"+id, "survey-catchall-"+id
				t.Cleanup(func() { balancer.UnregisterSurveyRule(ruleTag) })
				if err := srv.insertSurveyRule(t.Context(), ruleTag, inbound, "api"); err != nil {
					t.Fatal(err)
				}
			}
			for _, id := range []string{"A", "B"} {
				for _, network := range []xnet.Network{xnet.Network_TCP, xnet.Network_UDP} {
					r, err := xc.Routing.TestRoute(t.Context(), &routercmd.TestRouteRequest{RoutingContext: &routercmd.RoutingContext{InboundTag: "survey-catchall-" + id, Network: network, TargetPort: 443}})
					if err != nil {
						t.Fatal(err)
					}
					if r.GetOutboundTag() != "api" {
						t.Errorf("survey %s/%s routed through %q instead of survey target: catch-all shadowed measurement", id, network, r.GetOutboundTag())
					}
				}
			}
			live, err := xc.ListRules(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			positions := map[string]int{}
			for i, r := range live {
				positions[r.RuleTag] = i
			}
			for _, tag := range []string{"survey:catchall-A", "survey:catchall-B"} {
				if i, ok := positions[tag]; !ok || i >= positions["fallback"] {
					t.Errorf("survey rule %s not before fallback: %+v", tag, positions)
				}
			}
			if _, ok := positions["keep-user"]; !ok {
				t.Fatal("unrelated per-user rule lost")
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var disk struct {
				Routing json.RawMessage `json:"routing"`
			}
			if err := json.Unmarshal(raw, &disk); err != nil {
				t.Fatal(err)
			}
			if string(disk.Routing) != routing {
				t.Fatal("temporary survey mutated persistent routing")
			}
		})
	}
}
