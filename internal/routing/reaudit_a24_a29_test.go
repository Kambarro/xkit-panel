package routing

import (
	"strings"
	"testing"
)

// A-29: NormalizeTokenList убирает пустые/blank токены.
func TestNormalizeTokenListDropsBlanks(t *testing.T) {
	in := []string{"geosite:ru", "", "  ", "domain:example.com", " "}
	got := NormalizeTokenList(in)
	if len(got) != 2 {
		t.Fatalf("len=%d, want 2 (blanks dropped): %v", len(got), got)
	}
	if got[0] != "geosite:ru" || got[1] != "domain:example.com" {
		t.Fatalf("unexpected: %v", got)
	}
	// nil-safe
	if got := NormalizeTokenList(nil); len(got) != 0 {
		t.Fatalf("nil: %v", got)
	}
}

// A-29: ClashRules не плодит malformed `DOMAIN-SUFFIX,,DIRECT` для пустых
// токенов даже при прямом вызове (defence-in-depth).
func TestClashRulesNoMalformedBlankTokens(t *testing.T) {
	rules := ClashRules(
		[]string{"", "geosite:ru", "  "}, // direct с пустыми
		[]string{""},                      // proxy пустой
		[]string{"domain:ad.com"},         // block
		nil, nil, nil,
	)
	for _, r := range rules {
		if strings.Contains(r, ",,") {
			t.Fatalf("malformed rule с пустым токеном: %q", r)
		}
		if !strings.HasSuffix(r, ",DIRECT") && !strings.HasSuffix(r, ",REJECT") && !strings.HasSuffix(r, ",PROXY") {
			t.Fatalf("правило без target: %q", r)
		}
	}
	// block-правило должно присутствовать, direct geosite:ru — тоже
	foundBlock, foundDirect := false, false
	for _, r := range rules {
		if strings.Contains(r, "ad.com") && strings.HasSuffix(r, ",REJECT") {
			foundBlock = true
		}
		if strings.Contains(r, "GEOSITE,ru,DIRECT") {
			foundDirect = true
		}
	}
	if !foundBlock {
		t.Fatalf("block-правило потеряно: %v", rules)
	}
	if !foundDirect {
		t.Fatalf("direct geosite:ru потерян: %v", rules)
	}
}

// A-24: в режиме default (без custom) owner base доходит до Clash/Xray.
// Прежде main.go строил clashExtra/xrayExtra только в ветке `custom && allowed` —
// в режиме default генераторы не получали серверный дефолт владельца. Теперь
// merged rules собираются всегда; тест проверяет, что BaseRules.ProxySites
// попадают в Clash/Xray через MergedRulesBase(..., "default", ...).
func TestMergedRulesBaseDefaultCarriesOwnerBase(t *testing.T) {
	base := BaseRules{
		DirectSites: []string{"geosite:private"},
		ProxySites:  []string{"geosite:telegram"},
		BlockSites:  []string{"domain:ad.com"},
	}
	// custom НЕ разрешён (mergeMode="default") — custom пустой, base применяется
	d, p, b, _, _, _ := MergedRulesBase("default", CustomRules{}, base)
	has := func(list []string, want string) bool {
		for _, v := range list {
			if v == want {
				return true
			}
		}
		return false
	}
	if !has(d, "geosite:private") {
		t.Fatalf("owner direct не дошёл: %v", d)
	}
	if !has(p, "geosite:telegram") {
		t.Fatalf("owner proxy не дошёл: %v", p)
	}
	if !has(b, "domain:ad.com") {
		t.Fatalf("owner block не дошёл: %v", b)
	}
	// Clash получает proxy-правило (PROXY)
	clash := ClashRules(d, p, b, nil, nil, nil)
	foundProxy := false
	for _, r := range clash {
		if strings.Contains(r, "GEOSITE,telegram,PROXY") {
			foundProxy = true
		}
	}
	if !foundProxy {
		t.Fatalf("Clash не получил owner proxy-правило: %v", clash)
	}
	// Xray получает direct/block (proxy = catch-all по дизайну)
	xray := XrayRules(d, p, b, nil, nil, nil)
	foundXrayDirect := false
	for _, r := range xray {
		if r["outboundTag"] != "direct" {
			continue
		}
		dom, _ := r["domain"].([]string)
		for _, dd := range dom {
			if dd == "geosite:private" {
				foundXrayDirect = true
			}
		}
	}
	if !foundXrayDirect {
		t.Fatalf("Xray не получил owner direct-правило: %v", xray)
	}
}

// A-24: custom overlay НЕ применяется в режиме default даже если custom
// передан — owner base остаётся фундаментом, custom игнорируется.
func TestMergedRulesBaseDefaultIgnoresCustom(t *testing.T) {
	base := BaseRules{DirectSites: []string{"geosite:private"}}
	custom := CustomRules{DirectSites: []string{"domain:custom.com"}}
	d, _, _, _, _, _ := MergedRulesBase("default", custom, base)
	for _, v := range d {
		if v == "domain:custom.com" {
			t.Fatalf("custom применился в режиме default: %v", d)
		}
	}
}
