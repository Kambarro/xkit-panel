package subscription

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/routing"
)

func TestHappAndIncyDeeplinkRoutingValid(t *testing.T) {
	direct := []string{"domain:direct.example"}
	proxy := []string{"domain:proxy.example"}
	block := []string{"domain:block.example"}
	dip := []string{"192.0.2.0/24"}
	pip := []string{"198.51.100.0/24"}
	bip := []string{"203.0.113.0/24"}
	cases := map[string]struct {
		raw, prefix, global, last string
	}{
		"happ/ru-direct":  {routing.HappDeeplink("test", direct, proxy, block, dip, pip, bip), "happ://routing/onadd/", "true", "direct"},
		"happ/antifilter": {routing.AntifilterHappDeeplink("test", direct, proxy, block, dip, pip, bip), "happ://routing/onadd/", "false", "proxy"},
		"incy/ru-direct":  {routing.IncyDeeplink("test", direct, proxy, block, dip, pip, bip), "incy://routing/onadd/", "true", "direct"},
		"incy/antifilter": {routing.AntifilterIncyDeeplink("test", direct, proxy, block, dip, pip, bip), "incy://routing/onadd/", "false", "proxy"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := decodeRoutingDeeplink(t, tc.raw, tc.prefix)
			if err := validateDeeplinkRules(cfg, tc.global, tc.last); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDeeplinkValidatorRejectsConditionlessGroup(t *testing.T) {
	cfg := map[string]any{
		"GlobalProxy": "true", "RouteOrder": "block-proxy-direct",
		"DirectSites": []any{},
	}
	if err := validateDeeplinkRules(cfg, "true", "direct"); err == nil {
		t.Fatal("пустая группа правил принята")
	}
}

func decodeRoutingDeeplink(t *testing.T, raw, prefix string) map[string]any {
	t.Helper()
	if !strings.HasPrefix(raw, prefix) {
		t.Fatalf("prefix: %q", raw)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(raw, prefix))
	if err != nil {
		t.Fatalf("base64url: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(payload, &cfg); err != nil {
		t.Fatalf("JSON не парсится: %v", err)
	}
	return cfg
}

func validateDeeplinkRules(cfg map[string]any, global, last string) error {
	if got := cfg["GlobalProxy"]; got != global {
		return fmt.Errorf("GlobalProxy=%#v, want %q", got, global)
	}
	order, _ := cfg["RouteOrder"].(string)
	parts := strings.Split(order, "-")
	if len(parts) == 0 || parts[len(parts)-1] != last {
		return fmt.Errorf("catch-all в RouteOrder не последний (%q), want final %q", order, last)
	}
	for _, key := range []string{"DirectSites", "DirectIp", "ProxySites", "ProxyIp", "BlockSites", "BlockIp"} {
		value, ok := cfg[key]
		if !ok {
			continue
		}
		items, ok := value.([]any)
		if !ok || len(items) == 0 {
			return fmt.Errorf("%s: правило без условий: %#v", key, value)
		}
		for _, item := range items {
			if token, ok := item.(string); !ok || strings.TrimSpace(token) == "" {
				return fmt.Errorf("%s: пустое условие: %#v", key, item)
			}
		}
	}
	return nil
}
