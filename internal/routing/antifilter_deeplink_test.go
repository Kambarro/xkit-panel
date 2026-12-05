package routing

// A-05 regression: Happ/INCY antifilter deeplink'и обязаны нести blocked-list.
// До фикса BlockedDomains не передавались в ProxySites → при GlobalProxy=false
// заблокированные сайты уходили под catch-all DIRECT и не открывались.
// Тест декодирует готовый deeplink и проверяет реальный маркер из blocked-списка.

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func decodeDeeplink(t *testing.T, dl string) map[string]any {
	t.Helper()
	pfx := ""
	switch {
	case strings.HasPrefix(dl, "happ://routing/onadd/"):
		pfx = "happ://routing/onadd/"
	case strings.HasPrefix(dl, "incy://routing/onadd/"):
		pfx = "incy://routing/onadd/"
	default:
		t.Fatalf("неизвестный deeplink: %s", dl[:min(40, len(dl))])
	}
	raw := strings.TrimPrefix(dl, pfx)
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatalf("json decode: %v", err)
	}
	return cfg
}

func proxySites(cfg map[string]any) []string {
	raw, _ := cfg["ProxySites"].([]any)
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func TestAntifilterHappDeeplinkCarriesBlockedDomains(t *testing.T) {
	blocked := []string{"blocked.example", "another.example"}
	direct := []string{"domain:direct.example"}
	// A-05: вызов (как в main.go) сливает blocked-домены в ProxySites как
	// domain-токены — deeplink обязан их faithfully сериализовать.
	proxy := append(append([]string{}, "domain:always-proxy.example"), DomainTokens(blocked)...)
	dl := AntifilterHappDeeplink("XKIT", direct, proxy, nil, nil, nil, nil)
	cfg := decodeDeeplink(t, dl)
	// GlobalProxy=false — инверсия: proxy-список единственный путь через ноду.
	if cfg["GlobalProxy"] != "false" {
		t.Fatalf("GlobalProxy=%v want false (antifilter inversion)", cfg["GlobalProxy"])
	}
	ps := proxySites(cfg)
	// оба blocked-домена обязаны быть в ProxySites как domain:-токены.
	for _, b := range blocked {
		tok := "domain:" + b
		found := false
		for _, p := range ps {
			if p == tok {
				found = true
			}
		}
		if !found {
			t.Errorf("blocked-домен %s отсутствует в ProxySites %v (A-05: уходит DIRECT)", tok, ps)
		}
	}
}

func TestAntifilterIncyDeeplinkCarriesBlockedDomains(t *testing.T) {
	direct := []string{"domain:direct.example"}
	// A-05: INCY-merge blocked-доменов в ProxySites (как в main.go).
	proxy := append([]string{"domain:always-proxy.example"}, DomainTokens([]string{"blocked.example"})...)
	dl := AntifilterIncyDeeplink("XKIT", direct, proxy, nil, nil, nil, nil)
	cfg := decodeDeeplink(t, dl)
	if cfg["GlobalProxy"] != "false" {
		t.Fatalf("GlobalProxy=%v want false", cfg["GlobalProxy"])
	}
	ps := proxySites(cfg)
	// INCY при GlobalProxy=false: ProxySites = split-режим (только эти через прокси).
	// blocked обязан там быть, иначе уйдёт DIRECT.
	found := false
	for _, p := range ps {
		if p == "domain:blocked.example" {
			found = true
		}
	}
	if !found {
		t.Fatalf("blocked-домен отсутствует в INCY ProxySites %v (A-05)", ps)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
