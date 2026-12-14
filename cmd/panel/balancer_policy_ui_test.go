package main

import (
	"github.com/kambarro/xkit-panel/internal/store"
	"strings"
	"testing"
)

func TestExpertBalancerPolicy(t *testing.T) {
	html := nodeControlsHTML(t)
	_, part, ok := strings.Cut(html, `<div data-expert style="display:none" class="card p-5 mb-6" id="bal-policy">`)
	if !ok {
		t.Fatal("missing expert balancer policy")
	}
	part, _, _ = strings.Cut(part, `data-i18n="sticky_map"`)
	for key := range store.BalancerLimits() {
		if strings.Count(part, `name="`+key+`"`) != 1 {
			t.Errorf("missing or duplicate %s", key)
		}
	}
	if !strings.Contains(part, `name="select_by_quality"`) || !strings.Contains(part, "recommendBalancerSettings()") || strings.Contains(html, "интервалы — после перезапуска панели") {
		t.Fatal("policy not live")
	}
}
