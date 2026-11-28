package main

import (
	"strings"
	"testing"
)

func TestBBRGlobalToggleUI(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	for _, want := range []string{
		"BBR + TCP-буферы 16 МБ (транспортные потоки)",
		`id="bbr-enabled"`,
		"setBBR(this.checked)",
		"/api/system/bbr",
		"loadBBR()",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("в настройках нет %q", want)
		}
	}
	if strings.Contains(html, "TCP-кэш") || strings.Contains(html, "TCP cache") {
		t.Error("TCP-буферы ошибочно названы кэшем")
	}
}
