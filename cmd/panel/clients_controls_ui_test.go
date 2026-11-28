package main

import (
	"strings"
	"testing"
)

func TestClientsTableControlsAndOnlineStatus(t *testing.T) {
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
	for _, want := range []string{"toggleClient(", "deleteClient(", "c.online"} {
		if !strings.Contains(table, want) {
			t.Errorf("в таблице клиентов нет %q", want)
		}
	}
	endCards := strings.Index(html[end:], "if(id==='nodes')")
	if endCards < 0 || !strings.Contains(html[end:end+endCards], "c.online") {
		t.Error("в карточках клиентов нет online-статуса")
	}
}
