package main

import (
	"strings"
	"testing"
)

func TestNodePassportExpertUI(t *testing.T) {
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	start := strings.Index(html, `data-expert style="display:none" onclick="openNodePassport(`)
	if start < 0 {
		t.Fatal("пункт «Паспорт VPS» не скрыт за data-expert")
	}
	end := strings.Index(html[start:], "</button>")
	if end < 0 || !strings.Contains(html[start:start+end], "Паспорт VPS") {
		t.Fatal("пункт «Паспорт VPS» не найден")
	}
	for _, want := range []string{
		"runPassport(", "passportWarning", "/api/nodes/passport",
		"около 6 ГБ", "сторонним API", "white-space:pre-wrap",
		"showPassport(${escHtml(JSON.stringify(id))},'bench',${escHtml(JSON.stringify(name))})",
		"showPassport(${escHtml(JSON.stringify(id))},'ipregion',${escHtml(JSON.stringify(name))})",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("в UI паспорта нет %q", want)
		}
	}
}
