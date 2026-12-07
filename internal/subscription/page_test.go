package subscription

import (
	"strings"
	"testing"
)

func TestRenderPageAmneziaCard(t *testing.T) {
	out := RenderPage(PageData{
		Name: "ion", SubURL: "https://x/sub/abc", SubID: "abc", Locale: "ru",
		AmneziaVPNLink: "vpn://abc", AmneziaFrames: []string{"data:image/png;base64,AAA"},
	})
	if !strings.Contains(out, "awg-qr") || !strings.Contains(out, "vpn://abc") {
		t.Fatal("карточка Amnezia не отрендерена")
	}
	plain := RenderPage(PageData{Name: "ion", SubURL: "https://x/sub/abc", SubID: "abc", Locale: "ru"})
	if strings.Contains(plain, "awg-qr") {
		t.Fatal("карточка Amnezia не должна появляться без пира")
	}
}