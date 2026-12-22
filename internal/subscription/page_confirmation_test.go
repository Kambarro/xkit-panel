package subscription

import (
	"strings"
	"testing"
)

func TestPageAdFilterConfirmation(t *testing.T) {
	html := RenderPage(PageData{Name: "Demo", Locale: "ru", Domain: "example.com", SubURL: "https://example.com/demo"})
	_, js, ok := strings.Cut(html, "function saveAdsBlock(level)")
	if !ok {
		t.Fatal("missing filter handler")
	}
	js, _, _ = strings.Cut(js, "</script>")
	for _, s := range []string{"d.ok===true", "d.level===Number(level)", "d.applied===true", "не подтверждено"} {
		if !strings.Contains(js, s) {
			t.Errorf("missing ad filter confirmation: %s", s)
		}
	}
}
