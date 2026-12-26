package main

import (
	"strings"
	"testing"
)

func TestAppBypassSettingsControls(t *testing.T) {
	b, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{`id="exclude-apps-enabled"`, `id="exclude-apps-extra"`, `id="exclude-apps-builtin"`, `id="exclude-apps-provider"`, `id="exclude-apps-msg"`, "async function loadExcludeApps()", "async function saveExcludeApps()", "/api/routing/exclude-apps", "happ_provider_id", "extra_packages", `document.getElementById('exclude-apps-settings').addEventListener('toggle'`, "if(event.target.open&&expertMode&&!excludeAppsReady)loadExcludeApps();"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing wired UI control: %s", want)
		}
	}
}
