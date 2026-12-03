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

// Одна иконка (⋮) в строке/карточке ноды открывает ЕДИНУЮ модалку (openNodeHub),
// где собраны настройки, транспорт+MTU, тесты и управление (решение владельца:
// «разные иконки с разными меню» больше не нужны).
func TestNodeSingleHubButton(t *testing.T) {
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
		if !strings.Contains(view, "openNodeHub(") {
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
	hubStart := strings.Index(html, "async function openNodeHub(")
	if hubStart < 0 {
		t.Fatal("openNodeHub not defined")
	}
	hub := html[hubStart:]
	for _, want := range []string{"saveNodeSettings(", "changeTransport(", "testTunnel(", "doFailover(", "deleteNodeUI(", "ns-tunnel"} {
		if !strings.Contains(hub, want) {
			t.Errorf("openNodeHub missing %s", want)
		}
	}
}