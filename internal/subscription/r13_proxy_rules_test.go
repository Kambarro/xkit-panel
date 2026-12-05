package subscription

// r13_proxy_rules_test.go — R-13 (часть 1): Xray JSON-подписка выбрасывала
// proxy_sites/proxy_ip, а серверный RU-direct (включая regexp:.*\.ru$ и
// geoip:ru) перебивал явный выбор клиента. Тест фиксирует два контракта:
//  1) proxy-правила вообще попадают в routing.rules;
//  2) они стоят РАНЬШЕ серверного RU-direct и указывают на реальный прокси-outbound.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/routing"
)

func TestR13XrayJSONProxyRulesPrecedeRUDirect(t *testing.T) {
	links := []string{testVlessReality}
	extra := routing.XrayRules(nil, []string{"domain:example.ru"}, nil, nil, []string{"203.0.113.7"}, nil)
	raw := XrayJSONRouting(links, extra)

	var cfg struct {
		Routing struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("xray json: %v", err)
	}
	if len(cfg.Outbounds) == 0 {
		t.Fatal("нет outbounds")
	}
	proxyTag, _ := cfg.Outbounds[0]["tag"].(string)

	proxyIdx, proxyIPIdx, ruDirectIdx := -1, -1, -1
	for i, r := range cfg.Routing.Rules {
		for _, v := range toStrings(r["domain"]) {
			switch v {
			case "domain:example.ru":
				proxyIdx = i
			case "regexp:.*\\.ru$":
				if ruDirectIdx < 0 {
					ruDirectIdx = i
				}
			}
		}
		for _, v := range toStrings(r["ip"]) {
			if v == "203.0.113.7" {
				proxyIPIdx = i
			}
		}
	}

	if proxyIdx < 0 {
		t.Fatal("R-13: proxy_sites потерян — в routing.rules нет правила для domain:example.ru")
	}
	if proxyIPIdx < 0 {
		t.Fatal("R-13: proxy_ip потерян — в routing.rules нет правила для 203.0.113.7")
	}
	if ruDirectIdx < 0 {
		t.Fatal("серверный RU-direct пропал из конфига — сломалась база")
	}
	if proxyIdx > ruDirectIdx {
		t.Fatalf("proxy-правило (index %d) стоит ПОСЛЕ RU-direct (index %d): regexp:.*\\.ru$ перебьёт выбор клиента", proxyIdx, ruDirectIdx)
	}
	if proxyIPIdx > ruDirectIdx {
		t.Fatalf("proxy-IP правило (index %d) стоит ПОСЛЕ RU-direct (index %d)", proxyIPIdx, ruDirectIdx)
	}
	for _, i := range []int{proxyIdx, proxyIPIdx} {
		if tag, _ := cfg.Routing.Rules[i]["outboundTag"].(string); tag != proxyTag {
			t.Fatalf("proxy-правило index=%d идёт в outboundTag=%q, ожидался прокси-тег %q", i, tag, proxyTag)
		}
	}
	// маркер-заглушка не должен утечь в итоговый JSON
	if strings.Contains(raw, routing.XrayProxyTag) {
		t.Fatalf("в конфиг утёк служебный маркер %q", routing.XrayProxyTag)
	}
}

func toStrings(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// TestR13BalancerProxyRulesUseBalancerTag — при >1 прокси генератор включает
// клиентский балансер, и proxy-правила обязаны идти не в outboundTag, а в
// balancerTag (иначе правило указывает на тег, которого нет в балансируемой схеме).
func TestR13BalancerProxyRulesUseBalancerTag(t *testing.T) {
	links := []string{testVlessReality, testVlessWS}
	extra := routing.XrayRules(nil, []string{"domain:example.ru"}, nil, nil, nil, nil)
	raw := XrayJSONRouting(links, extra)
	if strings.Contains(raw, routing.XrayProxyTag) {
		t.Fatalf("маркер %q утёк в конфиг с балансером", routing.XrayProxyTag)
	}
	var cfg struct {
		Routing struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range cfg.Routing.Rules {
		for _, v := range toStrings(r["domain"]) {
			if v != "domain:example.ru" {
				continue
			}
			found = true
			if tag, _ := r["balancerTag"].(string); tag != "auto-balancer" {
				t.Fatalf("proxy-правило при балансере идёт в balancerTag=%q, ожидался auto-balancer", tag)
			}
			if _, has := r["outboundTag"]; has {
				t.Fatalf("proxy-правило при балансере не должно иметь outboundTag: %v", r)
			}
		}
	}
	if !found {
		t.Fatal("proxy-правило потеряно при включённом балансере")
	}
}

// TestR13AntifilterXrayProxyRulesUseAlias — в инверсии (antifilter) прокси-цель
// это алиас proxy-first; маркер не должен попасть в конфиг и вытеснить правило.
func TestR13AntifilterXrayProxyRulesUseAlias(t *testing.T) {
	links := []string{testVlessReality}
	extra := routing.XrayRules(nil, []string{"domain:example.ru"}, nil, nil, nil, nil)
	ar := AntifilterRules{BlockedDomains: []string{"blocked.example"}}
	raw := XrayJSONAntifilter(links, extra, ar, "https://panel.example/af")
	if strings.Contains(raw, routing.XrayProxyTag) {
		t.Fatalf("в antifilter-конфиг утёк служебный маркер %q", routing.XrayProxyTag)
	}
	var cfg struct {
		Routing struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		t.Fatalf("xray antifilter json: %v", err)
	}
	seen := false
	for _, r := range cfg.Routing.Rules {
		for _, v := range toStrings(r["domain"]) {
			if v == "domain:example.ru" {
				seen = true
				if tag, _ := r["outboundTag"].(string); tag != "proxy-first" {
					t.Fatalf("proxy-правило в инверсии идёт в %q, ожидался alias proxy-first", tag)
				}
			}
		}
	}
	if !seen {
		t.Fatal("proxy-правило потеряно в antifilter-конфиге")
	}
}