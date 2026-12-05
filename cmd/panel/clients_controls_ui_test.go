package main

import (
	"strings"
	"testing"
)

func TestClientsTableControlsAndStateColor(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	start := strings.Index(html, "document.getElementById('clients-table')")
	end := strings.Index(html, "document.getElementById('clients-cards')")
	if start < 0 || end <= start {
		t.Fatal("не найдены таблица и карточки клиентов")
	}
	table := html[start:end]
	for _, want := range []string{"toggleClient(", "deleteClient(", "setClientAdsBlock(", "client-enabled", "client-disabled", `'Ad blocking':'Блокировка рекламы'}</th>`} {
		if !strings.Contains(table, want) {
			t.Errorf("в таблице клиентов нет %q", want)
		}
	}
	endCards := strings.Index(html[end:], "if(id==='nodes')")
	if endCards < 0 || !strings.Contains(html[end:end+endCards], "setClientAdsBlock(") || !strings.Contains(html[end:end+endCards], "client-disabled") {
		t.Error("в карточках клиентов нет ad-block или цвета состояния")
	}
}

func TestClientsDeleteHandlersAndToggleRefresh(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	tableStart := strings.Index(html, "document.getElementById('clients-table')")
	cardsStart := strings.Index(html, "document.getElementById('clients-cards')")
	if tableStart < 0 || cardsStart <= tableStart {
		t.Fatal("не найдены разметки клиентов")
	}
	cardsEnd := strings.Index(html[cardsStart:], "if(id==='nodes')")
	if cardsEnd < 0 {
		t.Fatal("не найден конец разметки карточек клиентов")
	}
	for name, markup := range map[string]string{
		"table": html[tableStart:cardsStart],
		"cards": html[cardsStart : cardsStart+cardsEnd],
	} {
		if got := strings.Count(markup, `onclick="deleteClient('${c.email}')"`); got != 1 {
			t.Errorf("%s: deleteClient handlers=%d, want 1", name, got)
		}
		if strings.Contains(markup, "dismissSetup(") {
			t.Errorf("%s: чужой dismissSetup в строке клиента", name)
		}
		if !strings.Contains(markup, "toggleClient('${c.email}',this.checked)") {
			t.Errorf("%s: checkbox не вызывает toggleClient", name)
		}
	}

	toggleStart := strings.Index(html, "async function toggleClient(")
	toggleEnd := strings.Index(html[toggleStart:], "async function setClientAdsBlock(")
	if toggleStart < 0 || toggleEnd < 0 {
		t.Fatal("не найден toggleClient")
	}
	toggle := html[toggleStart : toggleStart+toggleEnd]
	if got := strings.Count(toggle, "loadScreen('clients')"); got != 2 {
		t.Fatalf("refresh после toggle=%d, want 2", got)
	}
	if got := strings.Count(toggle, "await loadScreen('clients')"); got != 2 {
		t.Errorf("await refresh после toggle=%d, want 2: статус может читаться до перерисовки", got)
	}
}
