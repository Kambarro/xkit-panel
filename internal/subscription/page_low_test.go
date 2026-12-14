package subscription

import (
	"strings"
	"testing"
)

// TestPageHappButtonWithoutCustom — BUG-12 (LOW, QA): Happ-кнопка применяет
// наши правила и без кастомного роутинга. С переносом кнопки в «Приложения» и
// удалением видимого редактора роутинга с публичной страницы: редактора
// id="routing-editor" на публичной странице НЕТ никогда (даже если владелец
// разрешил кастом — управлять им клиент не может отсюда), Happ-кнопка есть при
// непустом deeplink и живёт в карточке Apps; селектор блокировки рекламы есть.
func TestPageHappButtonWithoutCustom(t *testing.T) {
	d := PageData{Name: "client", SubURL: "https://m.com/s/x", Links: []string{testVlessWS},
		Locale: "ru", Domain: "m.com", RoutingDeeplink: "happ://routing/onadd/abc", AdsBlock: 0}
	page := RenderPage(d)
	if !strings.Contains(page, `href="happ://routing/onadd/abc"`) {
		t.Error("Happ-кнопка не отдана при непустом deeplink")
	}
	if strings.Contains(page, `id="routing-editor"`) {
		t.Error("редактор кастомных правил не должен присутствовать на публичной странице")
	}
	if !strings.Contains(page, `id="ads-sel"`) {
		t.Error("селектор блокировки рекламы (ads-sel) отсутствует")
	}
	if !strings.Contains(page, `Применить в Happ`) {
		t.Error("Happ-кнопка должна быть в карточке Приложения")
	}
}

// TestPageNoRoutingEditorEver — публичная страница не содержит ни редактора,
// ни SUB_ROUTING_URL, ни saveRouting: видимый роутинг убран полностью.
func TestPageNoRoutingEditorEver(t *testing.T) {
	d := PageData{Name: "c", SubURL: "https://m/s/x", Links: []string{testVlessWS},
		Locale: "ru", Domain: "m", RoutingDeeplink: "happ://routing/onadd/abc", AdsBlock: 1}
	page := RenderPage(d)
	for _, bad := range []string{`id="routing-editor"`, "SUB_ROUTING_URL", "saveRouting", "toggleRoutingEditor", "rt-mode", `'/routing'`, `"/routing"`, "allow_custom_routing"} {
		if strings.Contains(page, bad) {
			t.Errorf("публичная страница содержит удалённый роутинг-артефакт: %q", bad)
		}
	}
}

// TestDetectFormatUnknownQuery — BUG-12: ?format=bogus молча отдавал raw.
// Неизвестный явный format → "invalid" (handler отдаст 400).
func TestDetectFormatUnknownQuery(t *testing.T) {
	if f, _ := DetectFormat("SomeApp/1.0", "*/*", "bogus"); f != "invalid" {
		t.Errorf("format=bogus → %q, want invalid (400)", f)
	}
	// пустой format — обычная UA-логика
	if f, _ := DetectFormat("SomeApp/1.0", "*/*", ""); f != "raw" {
		t.Errorf("пустой format → %q, want raw", f)
	}
}
