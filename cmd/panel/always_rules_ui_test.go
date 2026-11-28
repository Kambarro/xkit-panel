package main

import (
	"strings"
	"testing"
)

func TestAlwaysRulesUIHasCategoryPickersAndSave(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	checks := []string{
		`onclick="saveAlwaysRules()"`,
		`id="always-proxy-category"`,
		`id="always-direct-category"`,
		`addAlwaysCategory('proxy')`,
		`addAlwaysCategory('direct')`,
		`function renderAlwaysCategoryOptions()`,
		`proxy_categories:`,
		`direct_categories:`,
		`proxy_domains:`,
		`direct_domains:`,
		`loadRoutingMode();`,
	}
	for _, want := range checks {
		if !strings.Contains(html, want) {
			t.Errorf("в UI always-правил нет %q", want)
		}
	}
}
