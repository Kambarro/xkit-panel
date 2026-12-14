package balancer

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
	router "github.com/xtls/xray-core/app/router"
	"strings"
	"testing"
)

func TestOwnerBeforeAdsAndRU(t *testing.T) {
	const email = "a@example.test"
	in := routingInputs{mode: "ru-direct", hasNodes: true, clients: []store.Client{{Email: email, Enabled: true}}, levels: map[string]int{email: 1}, base: map[string]*store.Assignment{email: {NodeID: "node"}}, nodeByID: map[string]*store.Node{"node": {ID: "node", Enabled: true}}, always: routing.AlwaysRules{DirectDomains: []string{"direct.ru"}, ProxyDomains: []string{"proxy.ru"}}}
	_, raw, err := in.userRules(nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := renderRoutingConfig([]byte(`{"routing":{"rules":[]}}`), in.mode, true, "", in.always, raw)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Routing struct {
			Rules []struct{ RuleTag, OutboundTag string }
		}
	}
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	var tags []string
	for _, r := range cfg.Routing.Rules {
		tags = append(tags, strings.Split(r.RuleTag, ":")[0])
		if strings.HasPrefix(r.RuleTag, "apd:") && r.OutboundTag != "node" {
			t.Fatal(r)
		}
	}
	if got := strings.Join(tags, ","); got != "always-direct-domain,apd,ads,ru-ip,ru-domain,c" {
		t.Fatal(got)
	}
}
func TestRollbackPriority(t *testing.T) {
	r := func(tag string) *router.RoutingRule {
		return &router.RoutingRule{RuleTag: tag, UserEmail: []string{"a"}}
	}
	old := &router.Config{Rule: []*router.RoutingRule{r("always-direct-domain"), r("ads:a"), r("ru-domain"), r("foreign"), r("c:a:NL")}}
	got := previousLiveRules(old, []*router.RoutingRule{r("apd:a"), r("c:a:DE")})
	var tags []string
	for _, v := range got {
		tags = append(tags, v.GetRuleTag())
	}
	if strings.Join(tags, ",") != "always-direct-domain,apd:a,ads:a,ru-domain,foreign,c:a:NL" {
		t.Fatal(tags)
	}
}
