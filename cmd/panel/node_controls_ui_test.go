package main

import (
	"strings"
	"testing"
)

func nodeControlsHTML(t *testing.T) string {
	t.Helper()
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestNodeControlsParityAndUniqueMenus(t *testing.T) {
	html := nodeControlsHTML(t)
	tableStart := strings.Index(html, `document.getElementById('nodes-table')`)
	cardsStart := strings.Index(html, `document.getElementById('nodes-cards')`)
	cardsEnd := strings.Index(html[cardsStart:], "if(id==='nodes'){loadNodesQuality")
	if tableStart < 0 || cardsStart <= tableStart || cardsEnd < 0 {
		t.Fatal("node views not found")
	}
	table := html[tableStart:cardsStart]
	cards := html[cardsStart : cardsStart+cardsEnd]
	for name, view := range map[string]string{"table": table, "cards": cards} {
		for _, call := range []string{"openNodeManage(", "toggleNodeMenu(event,"} {
			if !strings.Contains(view, call) {
				t.Errorf("%s missing %s", name, call)
			}
		}
	}
	if !strings.Contains(table, `id="nm-t-${n.id}"`) || !strings.Contains(cards, `id="nm-c-${n.id}"`) {
		t.Error("table and cards must use distinct menu ids")
	}
	menuStart := strings.Index(html, "function toggleNodeMenu(")
	menuEnd := strings.Index(html[menuStart:], "document.addEventListener('click'")
	menu := html[menuStart : menuStart+menuEnd]
	if !strings.Contains(menu, "ev.currentTarget.nextElementSibling") {
		t.Error("menu must be resolved relative to its button")
	}
	if !strings.Contains(menu, "deleteNodeUI(") {
		t.Error("node menu has no delete action")
	}
}
