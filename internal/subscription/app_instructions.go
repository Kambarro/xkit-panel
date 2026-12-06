package subscription

import (
	"fmt"
	"html"
	"net/url"
	"strings"
)

func appBypassInstructions(d PageData, en bool) string {
	t := func(ru, eng string) string {
		if en {
			return eng
		}
		return ru
	}
	info := `<div class="muted" style="margin-top:.7rem">` + t("Список исключений — только Android. Он не скрывает tun-интерфейс и факт VPN; обход означает прямой выход приложения через сеть устройства, без защиты VPN.", "The exclusion list is Android-only. It does not hide the tun interface or VPN usage. Bypassed apps use the device network directly, without VPN protection.") + `</div>`
	if d.Platform != "android" && d.Platform != "unknown" {
		return info + `<p class="muted">` + t("Для этой платформы автоприменение Android-списка недоступно. Доменные правила не равнозначны исключению приложений. Другие клиенты — на свой страх и риск.", "Android app exclusions cannot be applied automatically on this platform. Domain rules are not app exclusions. Other clients are used at your own risk.") + `</p>`
	}
	status := t("Автовыдача исключений выключена администратором. Доступна ручная настройка.", "Automatic exclusion delivery is disabled by the administrator. Manual setup remains available.")
	if d.AppBypassEnabled {
		status = t("INCY: обновите подписку и переподключитесь; проверьте список в настройках раздельного туннелирования.", "INCY: refresh the subscription, reconnect, then verify the split-tunnel app list.")
	}
	happ := t("Happ: автоприменение требует ProviderID у администратора. Без него настройте обход вручную. Параметры подписки могут заменить ваш локальный список.", "Happ: automatic application requires the administrator's ProviderID. Without it, configure bypass manually. Subscription parameters may replace your local app list.")
	if d.AppBypassEnabled && d.HappAppBypass {
		happ = t("Happ: ProviderID настроен. Обновите подписку, подтвердите настройки, если клиент запросит, и переподключитесь. Список провайдера заменяет локальный.", "Happ: ProviderID is configured. Refresh the subscription, approve settings if prompted, then reconnect. The provider list replaces your local list.")
	}
	info += `<p class="muted" style="margin-top:.5rem">` + status + `</p><p class="muted">` + happ + `</p>`
	info += `<details style="margin-top:.8rem"><summary>` + t("Ручная настройка приложений", "Manual app setup") + `</summary><ol style="padding-left:1.2rem;margin:.5rem 0">` +
		`<li>` + t("v2rayNG: Настройки → Раздельное туннелирование / Per-app proxy → включить → режим обхода выбранных приложений. Выберите пакеты из списка ниже.", "v2rayNG: Settings → Per-app proxy → enable → bypass selected apps. Select the packages listed below.") + `</li>` +
		`<li>` + t("NekoBox / Karing: откройте выбор приложений / Proxy by Application, выберите режим «все, кроме выбранных» и отметьте приложения из списка. Названия пунктов зависят от версии.", "NekoBox / Karing: open Per-app / Proxy by Application, choose all except selected apps, and select the listed apps. Menu labels vary by version.") + `</li>` +
		`<li>` + t("AmneziaVPN / AmneziaWG: в раздельном туннелировании выберите «Приложения из списка НЕ через VPN». Обычный QR не гарантирует импорт этого списка.", "AmneziaVPN / AmneziaWG: in split tunneling select apps that must NOT use the VPN. The standard QR does not guarantee app-list import.") + `</li>` +
		`<li>` + t("Переподключитесь и проверьте выбранное приложение. Если в клиенте нет импорта списка, отметьте приложения вручную — текстовый файл не является конфигом VPN.", "Reconnect and verify the selected app. If the client has no app-list importer, select the apps manually: the text file is not a VPN config.") + `</li></ol>`
	if len(d.AppPackages) > 0 {
		listURL := d.SubURL
		if u, err := url.Parse(d.SubURL); err == nil {
			q := u.Query()
			q.Set("format", "android-apps")
			u.RawQuery = q.Encode()
			listURL = u.String()
		}
		info += fmt.Sprintf(`<textarea id="android-apps-list" readonly rows="7" style="width:100%%;font:12px monospace;overflow-wrap:anywhere;box-sizing:border-box" aria-label="Android packages">%s</textarea><button class="copy-btn" onclick="copyText(document.getElementById('android-apps-list').value)">%s</button> <a class="app-btn" href="%s">%s</a>`, html.EscapeString(strings.Join(d.AppPackages, "\n")), t("Копировать список", "Copy list"), html.EscapeString(listURL), t("Скачать список", "Download list"))
	}
	info += `</details><p class="muted" style="margin-top:.5rem">` + t("При режиме «Всегда включённый VPN / Блокировать без VPN» Android может заблокировать исключённым приложениям интернет. Не отключайте эту защиту, не понимая последствий. Остальные клиенты — на свой страх и риск; проверяйте настройки на устройстве.", "Android Always-on VPN / Block without VPN may deny internet access to bypassed apps. Do not disable this protection without understanding the consequences. Other clients are used at your own risk; verify device settings.") + `</p>`
	return info
}
