package subscription

import (
	"strings"
	"testing"
)

func TestAntifilterRemoteProvidersDoNotDependOnInlineDomains(t *testing.T) {
	ar := AntifilterRules{}
	const base = "https://master.example.com/s-x/abc/antifilter"
	clash := ClashYAMLAntifilter([]string{testVlessReality}, nil, ar, base)
	if !strings.Contains(clash, "xkit-blocked-domains") {
		t.Fatalf("remote domain provider must not depend on inline domains:\n%s", clash)
	}
	if !strings.Contains(clash, "xkit-blocked-ip") || !strings.HasSuffix(clash, "  - MATCH,DIRECT\n") {
		t.Fatalf("IP antifilter fallback must remain valid:\n%s", clash)
	}
	singbox := SingboxJSONAntifilter([]string{testVlessReality}, ar, base)
	if !strings.Contains(singbox, "xkit-blocked-domains") {
		t.Fatalf("remote sing-box domain rule-set must not depend on inline domains:\n%s", singbox)
	}
	if !strings.Contains(singbox, "xkit-blocked-ip") || !strings.Contains(singbox, `"final": "direct"`) {
		t.Fatalf("sing-box IP antifilter fallback must remain valid:\n%s", singbox)
	}
}
