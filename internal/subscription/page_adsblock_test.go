package subscription

import (
	"strings"
	"testing"
)

// TestPageAdsBlockSelector — публичный селектор блокировки рекламы рядом со
// страной выхода: карточка с id="ads-sel", три уровня (off/ads/ads+trackers),
// сервер-side selected совпадает с AdsBlock; saveAdsBlock/revert на failure.
func TestPageAdsBlockSelector(t *testing.T) {
	base := PageData{Name: "c", SubURL: "https://m/s/x", Links: []string{testVlessWS},
		Locale: "ru", Domain: "m", RoutingDeeplink: "happ://routing/onadd/abc"}
	cases := []int{0, 1, 2}
	for _, lvl := range cases {
		d := base
		d.AdsBlock = lvl
		page := RenderPage(d)
		if !strings.Contains(page, `id="ads-sel"`) {
			t.Fatalf("level %d: ads-sel missing", lvl)
		}
		// правильный option выбран сервер-side.
		want := strings.TrimSpace(``) // placeholder
		_ = want
		if !strings.Contains(page, `value="0"`) || !strings.Contains(page, `value="1"`) || !strings.Contains(page, `value="2"`) {
			t.Fatalf("level %d: not all three options present", lvl)
		}
		// data-prev инициализирован сервером для revert-on-failure.
		if !strings.Contains(page, `data-prev="`) {
			t.Fatalf("level %d: data-prev missing", lvl)
		}
		// selected только на текущем уровне.
		switch lvl {
		case 0:
			if !strings.Contains(page, `value="0" selected`) {
				t.Fatalf("level 0: option 0 not selected")
			}
			if strings.Contains(page, `value="1" selected`) || strings.Contains(page, `value="2" selected`) {
				t.Fatalf("level 0: another option selected")
			}
		case 1:
			if !strings.Contains(page, `value="1" selected`) {
				t.Fatalf("level 1: option 1 not selected")
			}
		case 2:
			if !strings.Contains(page, `value="2" selected`) {
				t.Fatalf("level 2: option 2 not selected")
			}
		}
		// saveAdsBlock + revert logic присутствует.
		if !strings.Contains(page, "saveAdsBlock") || !strings.Contains(page, "SUB_ADSBLOCK_URL") {
			t.Fatalf("level %d: saveAdsBlock/URL missing", lvl)
		}
		// Happ-кнопка в Apps (не в отдельной карточке роутинга).
		if !strings.Contains(page, `href="happ://routing/onadd/abc"`) {
			t.Fatalf("level %d: Happ deeplink missing", lvl)
		}
		// видимого роутинг-редактора нет.
		if strings.Contains(page, `id="routing-editor"`) {
			t.Fatalf("level %d: routing editor must be absent", lvl)
		}
	}
}

// TestPageAdsBlockLabels — подписи уровней читаемы (ru/en).
func TestPageAdsBlockLabels(t *testing.T) {
	d := PageData{Name: "c", SubURL: "https://m/s/x", Links: []string{testVlessWS},
		Locale: "ru", Domain: "m", AdsBlock: 1}
	ru := RenderPage(d)
	if !strings.Contains(ru, "Реклама") || !strings.Contains(ru, "трекеры") {
		t.Fatalf("ru labels missing:\n%s", ru)
	}
	d.Locale = "en"
	en := RenderPage(d)
	if !strings.Contains(en, "Ads + trackers") {
		t.Fatalf("en label missing:\n%s", en)
	}
}
