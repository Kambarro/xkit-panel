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

// Одна кнопка настроек в строке/карточке ноды открывает ЕДИНУЮ модалку (openNodeHub),
// где собраны настройки, транспорт+MTU, тесты и управление (решение владельца:
// «разные иконки с разными меню» больше не нужны).
func TestNodeSingleHubButton(t *testing.T) {
	html := nodeControlsHTML(t)
	tableStart := strings.Index(html, `document.getElementById('nodes-table')`)
	cardsStart := strings.Index(html, `document.getElementById('nodes-cards')`)
	cardsEnd := strings.Index(html[cardsStart:], "if(id==='nodes'){pollProvisioningNodes")
	if tableStart < 0 || cardsStart <= tableStart || cardsEnd < 0 {
		t.Fatal("node views not found")
	}
	table := html[tableStart:cardsStart]
	cards := html[cardsStart : cardsStart+cardsEnd]
	for name, view := range map[string]string{"table": table, "cards": cards} {
		if !strings.Contains(view, "openNodeHub(") || strings.Count(view, "${nodeSettingsButton(n)}") != 1 {
			t.Errorf("%s missing openNodeHub(", name)
		}
		// старые разрозненные иконки/меню не должны остаться в строке/карточке
		for _, gone := range []string{"openNodeManage(", "toggleNodeMenu(event,", "openNodeSettingsModal("} {
			if strings.Contains(view, gone) {
				t.Errorf("%s still has legacy control %s", name, gone)
			}
		}
	}
	// в хаб-модалке присутствуют ключевые секции
	hub := fnBody(html, "async function openNodeHub(", "let passportPollTimer")
	for _, want := range []string{"bindNodeSettings(id,n)", "changeTransport(", "nodeCheck(", "doFailover(", "actionTile('trash','deleteNodeUI',{id,name}", "ns-tunnel"} {
		if !strings.Contains(hub, want) {
			t.Errorf("openNodeHub missing %s", want)
		}
	}
	dash := fnBody(html, "function renderDashNodes(", "function fetchWithTimeout(")
	if strings.Contains(html, "data-dash-manage") || !strings.Contains(dash, "nodeSettingsButton(n,") {
		t.Fatal("dashboard must reuse the node action without a second click handler")
	}
}
