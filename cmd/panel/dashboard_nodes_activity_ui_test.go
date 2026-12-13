package main

import (
	"strings"
	"testing"
)

func TestDashboardNodeLabelsAndSharedClientActivityUI(t *testing.T) {
	b, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, must := range []string{"Активны за 10 с", "/api/clients/activity", "clientActivityBadge(c)", "tr('Онлайн','Online')", "Number.isFinite(n.online_clients)", "n.online_clients} ${tr('из','of')}", "Трафик за 24 ч", "<summary", "data-dash-node"} {
		if !strings.Contains(src, must) {
			t.Errorf("missing UI control/label %q", must)
		}
	}
	if strings.Count(src, "${clientActivityBadge(c)}") != 2 {
		t.Error("client activity must be visible in both table and cards")
	}
	start := strings.Index(src, "function renderDashNodes(")
	end := strings.Index(src, "const DOCTOR_KEY=")
	if start < 0 || end <= start || strings.Contains(src[start:end], "лимит не задан") {
		t.Error("node row must not render a placeholder provider quota")
	}
}
