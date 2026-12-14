package balancer

import (
	"fmt"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestAdsBlockUserRules(t *testing.T) {
	clients := []store.Client{
		{Email: "one@example.com", Enabled: true},
		{Email: "two@example.com", Enabled: true},
		{Email: "off@example.com", Enabled: false},
	}
	pb, jsonRules, err := adsBlockUserRules(clients, map[string]int{
		"one@example.com": 1, "two@example.com": 2, "off@example.com": 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pb) != 2 || len(jsonRules) != 2 {
		t.Fatalf("rules=%d/%d, want 2", len(pb), len(jsonRules))
	}
	for i, email := range []string{"one@example.com", "two@example.com"} {
		rule := pb[i]
		if !strings.HasPrefix(rule.RuleTag, fmt.Sprintf("ads:v1:%d:", i+1)) || rule.GetTag() != "blackhole" {
			t.Errorf("rule %d = %s → %s", i, rule.RuleTag, rule.GetTag())
		}
		if len(rule.UserEmail) != 1 || rule.UserEmail[0] != email {
			t.Errorf("users=%v", rule.UserEmail)
		}
		if len(rule.Domain) == 0 {
			t.Errorf("rule %d has no domains", i)
		}
	}
	second := jsonRules[1].(map[string]any)
	domains := second["domain"].([]string)
	joined := ""
	for _, domain := range domains {
		joined += domain + ";"
	}
	for _, want := range []string{"geosite:category-ads-all", "geosite:win-spy", "domain:mc.yandex.ru"} {
		if !containsToken(joined, want) {
			t.Errorf("level 2 missing %s: %s", want, joined)
		}
	}
	if !isUserRuleTag("ads:one@example.com") {
		t.Error("ads rule tag is not managed")
	}
}

func containsToken(list, token string) bool {
	for i := 0; i+len(token) <= len(list); i++ {
		if list[i:i+len(token)] == token {
			return true
		}
	}
	return false
}
