package main

import (
	"os"
	"strings"
	"testing"
)

func TestCamoScreenLoadsCurrentStatus(t *testing.T) {
	data, err := os.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	start := strings.Index(html, "async function loadScreen(id)")
	end := strings.Index(html[start:], "applyLang();loadScreen('dash')")
	if start < 0 || end < 0 {
		t.Fatal("loadScreen не найден")
	}
	body := html[start : start+end]
	if !strings.Contains(body, "if(id==='camo'){loadCamo();}") {
		t.Fatal("открытие камуфляжа не загружает /api/camo: метаданные появятся только после генерации")
	}
}
