package main

import (
	"strings"
	"testing"
)

func TestFourFeaturesUI(t *testing.T) {
	html := nodeControlsHTML(t)
	for _, want := range []string{
		"/api/clients/ads-block", "setClientAdsBlock", "c.ads_block",
		"clientBarClass(c)", "sbar sbar-bad sbar-off", "sbar sbar-ok",
		`data-rent-date type="date"`, "expiry_date:value", "expiry_days:Number(value)", "bindRent('node',id)", "/api/rental",
		"/api/nodes/provision-status", "data-provision=\"${n.id}\"", "pollProvisioningNodes",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("UI missing %q", want)
		}
	}
	if strings.Count(html, "${nodeRentLabel(n)}") != 2 {
		t.Error("rental date must appear in both node views")
	}
	start := strings.Index(html, "if(id==='clients')")
	end := strings.Index(html[start:], "if(id==='nodes')")
	clients := html[start : start+end]
	for _, unwanted := range []string{"'online'", "'онлайн'", "'offline'", "'офлайн'", "'active'", "'активен'"} {
		if strings.Contains(clients, unwanted) {
			t.Errorf("duplicate status label %q remains", unwanted)
		}
	}
	// Check the whole page: a detached JS handler could still call the old API.
	for _, obsolete := range []string{"ns-expiry", "expiry_date:expD", "переключит клиентов на другие ноды", "switches clients to other nodes automatically", "Custom routing", "Кастомный роутинг", "setAllowRouting", "allow_custom_routing", "/api/clients/routing/allow", "/api/clients/routing?", `'/api/clients/routing'`, `"/api/clients/routing"`} {
		if strings.Contains(html, obsolete) {
			t.Errorf("obsolete UI: %q", obsolete)
		}
	}
}
