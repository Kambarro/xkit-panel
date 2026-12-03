package main

import (
	"strings"
	"testing"
)

func TestFourFeaturesUI(t *testing.T) {
	html := nodeControlsHTML(t)
	for _, want := range []string{
		"/api/clients/ads-block", "setClientAdsBlock", "c.ads_block",
		"client-enabled", "client-disabled",
		"name=\"expiry_date\"", "expiry_date:f.get('expiry_date')", "expiry_date:expD",
		"/api/nodes/provision-status", "data-provision=\"${n.id}\"", "pollProvisioningNodes",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("UI missing %q", want)
		}
	}
	start := strings.Index(html, "if(id==='clients')")
	end := strings.Index(html[start:], "if(id==='nodes')")
	clients := html[start : start+end]
	for _, unwanted := range []string{"'online'", "'онлайн'", "'offline'", "'офлайн'", "'active'", "'активен'"} {
		if strings.Contains(clients, unwanted) {
			t.Errorf("duplicate status label %q remains", unwanted)
		}
	}
	settingsStart := strings.Index(html, "async function openClientSettings")
	settingsEnd := strings.Index(html[settingsStart:], "async function loadClientSquad")
	settings := html[settingsStart : settingsStart+settingsEnd]
	if strings.Contains(settings, "Custom routing") || strings.Contains(settings, "Кастомный роутинг") || strings.Contains(settings, "setAllowRouting") {
		t.Error("per-client free-form routing UI must be removed")
	}
}
