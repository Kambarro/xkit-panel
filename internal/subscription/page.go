package subscription

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/util"
)

// PageData — данные для браузерной страницы подписки.
type PageData struct {
	Name       string
	SubURL     string
	Links      []string
	QRDataURL  string // data:image/png;base64 (go-qrcode в процесс, внешний API запрещён)
	UsedBytes  int64
	QuotaBytes int64
	Expiry     int64
	Platform   string
	Locale     string
	Domain     string
	// P2 роутинг: Happ-кнопка применяет наши правила (deeplink строится всегда).
	// Видимый редактор кастомного роутинга убран с публичной страницы (владелец);
	// клиент управляет только пресетом блокировки рекламы — AdsBlock, рядом со страной.
	RoutingDeeplink  string   // happ://routing/onadd/… (кнопка «Применить в Happ» в карточке Apps)
	AdsBlock         int      // 0=выкл, 1=реклама, 2=реклама+трекеры — публичный селектор
	SubID            string   // для публичного API (страна/ads-block)
	AppPackages      []string // canonical Android package list; never domain/IP rules
	AppBypassEnabled bool
	HappAppBypass    bool // delivery requires the owner's configured Happ ProviderID
	// AmneziaWG: если у клиента есть пир — карточка с multi-frame QR (тот же
	// генератор, что /amnezia). Пусто → карточка скрыта.
	AmneziaVPNLink string
	AmneziaFrames  []string // data:image/png;base64 кадры
}

//go:embed page.css
var pageCSS string

// RenderPage — HTML-страница подписки (УРОК: голый base64 в браузере бесполезен).
// Тёмная/светлая тема, QR, трафик/срок, кнопки приложений, инструкции по платформе.
// Образец UX — Kitsune internal/sub/page.go + connect.go.
func RenderPage(d PageData) string {
	en := d.Locale == "en"
	t := func(ru, enStr string) string {
		if en {
			return enStr
		}
		return ru
	}
	// трафик
	used := util.HumanBytes(d.UsedBytes)
	quota := t("безлимит", "unlimited")
	pct := 0
	if d.QuotaBytes > 0 {
		quota = util.HumanBytes(d.QuotaBytes)
		pct = int(float64(d.UsedBytes) / float64(d.QuotaBytes) * 100)
		if pct > 100 {
			pct = 100
		}
	}
	status, state := t("Активна", "Active"), ""
	expiry, remaining := t("Бессрочно", "No expiry"), ""
	if d.Expiry > 0 {
		end := time.Unix(d.Expiry, 0)
		expiry = end.Format(t("02.01.2006", "02 Jan 2006"))
		left := time.Until(end)
		switch {
		case left <= 0:
			status, state = t("Истекла", "Expired"), " limited"
		case left >= 48*time.Hour:
			remaining = fmt.Sprintf(t("осталось %d дн.", "%d days left"), int(left.Hours()/24))
		case left >= time.Hour:
			remaining = fmt.Sprintf(t("осталось %d ч.", "%d hours left"), int(left.Hours()))
		default:
			remaining = t("меньше часа", "less than an hour")
		}
	}
	if state == "" && d.QuotaBytes > 0 && d.UsedBytes >= d.QuotaBytes {
		status, state = t("Лимит исчерпан", "Limit reached"), " limited"
	}
	if en {
		units := strings.NewReplacer("КБ", "KB", "МБ", "MB", "ГБ", "GB", "ТБ", "TB", "ПБ", "PB", " Б", " B")
		used, quota = units.Replace(used), units.Replace(quota)
	}
	// ссылки с копированием: имя из remark (протокол + страна), не «Профиль N».
	linksHTML := ""
	for i, l := range d.Links {
		label := linkLabel(l, i, en)
		linksHTML += fmt.Sprintf(`<div class="link-card"><div class="link-label">%s</div><div class="link-row"><code class="link-url">%s</code><button class="copy-btn" onclick="copyText(this.previousElementSibling.textContent)">%s</button></div></div>`,
			html.EscapeString(label), html.EscapeString(l), t("копировать", "copy"))
	}
	// инструкции по платформе
	apps := platformApps(d.Platform, en)
	appsHTML := ""
	for _, a := range apps {
		appsHTML += fmt.Sprintf(`<a class="app-btn" href="%s" target="_blank" rel="noopener noreferrer">%s</a>`, a.URL, a.Name)
	}
	appsHTML += appBypassInstructions(d, en)
	qrBlock := ""
	if d.QRDataURL != "" {
		qrBlock = fmt.Sprintf(`<img src="%s" alt="QR"><figcaption>%s</figcaption>`, html.EscapeString(d.QRDataURL), t("Сканируйте QR-код в приложении", "Scan the QR code in your app"))
	}
	trafficBar := ""
	if d.QuotaBytes > 0 {
		trafficBar = fmt.Sprintf(`<progress value="%d" max="100" aria-label="%s"></progress>`, pct, t("Использовано трафика", "Traffic used"))
	}
	// Блокировка рекламы/трекеров — публичный селектор возле страны выхода.
	// УРОК (владелец): видимый редактор роутинга убран с публичной страницы;
	// Happ-кнопка применяет наши правила и живёт в карточке «Приложения».
	adsOpts := ""
	for _, lv := range []struct {
		v       int
		ru, enL string
	}{
		{0, "Выключено", "Off"},
		{1, "Реклама", "Ads"},
		{2, "Реклама + трекеры", "Ads + trackers"},
	} {
		sel := ""
		if lv.v == d.AdsBlock {
			sel = " selected"
		}
		adsOpts += fmt.Sprintf(`<option value="%d"%s>%s</option>`, lv.v, sel, t(lv.ru, lv.enL))
	}
	adsCard := fmt.Sprintf(`<div class="card"><div class="section-title" id="ads-title">%s</div><div class="muted" style="margin-bottom:.5rem">%s</div>
<select aria-labelledby="ads-title" id="ads-sel" data-prev="%d" onchange="saveAdsBlock(this.value)" style="width:100%%;padding:.5rem;border-radius:8px;background:var(--bg);color:var(--text);border:1px solid var(--border);font-size:.9rem">%s</select>
<div id="ads-msg" class="muted" style="margin-top:.4rem;font-size:.8rem"></div></div>`,
		t("Блокировка рекламы", "Ad blocking"),
		t("Уровень блокировки рекламы и трекеров. Применяется сразу; обновите подписку в приложении.", "Ad and tracker blocking level. Applies instantly; refresh the subscription in your app."),
		d.AdsBlock, adsOpts)
	// Happ-кнопка применяет наши правила (deeplink строится всегда, даже без кастома);
	// убрана из отдельной карточки роутинга — теперь в «Приложения».
	if d.RoutingDeeplink != "" {
		appsHTML = fmt.Sprintf(`<a class="app-btn" href="%s">📲 %s</a>`, html.EscapeString(d.RoutingDeeplink), t("Применить в Happ", "Apply in Happ")) + appsHTML
	}

	// Карточка AmneziaWG: multi-frame QR (Amnezia сканирует только анимацию),
	// кнопки vpn:// и .conf. Тот же генератор кадров, что /amnezia.
	amneziaCard := ""
	if d.AmneziaVPNLink != "" && len(d.AmneziaFrames) > 0 {
		framesJSON, _ := json.Marshal(d.AmneziaFrames)
		note := t("Сканируйте QR в приложении Amnezia", "Scan the QR in the Amnezia app")
		if len(d.AmneziaFrames) > 1 {
			note = t("Анимированный QR — держите камеру, пока приложение не считает все кадры", "Animated QR — hold the camera until the app captures every frame")
		}
		amneziaCard = fmt.Sprintf(`<div class="card"><div class="section-title">🛡 AmneziaWG</div>
<a class="app-btn" href="%s">📲 %s</a>
<a class="app-btn" href="%s/amnezia?format=conf">⬇ .conf</a>
<div class="qr-wrap"><img id="awg-qr" width="216" height="216" alt="QR"><div class="qr-hint" id="awg-qr-note">%s</div><div class="qr-hint" id="awg-qr-count"></div></div>
</div>
<script>(function(){var f=%s;var im=document.getElementById('awg-qr');var c=document.getElementById('awg-qr-count');if(!f.length)return;var i=0;function s(){im.src=f[i];if(f.length>1&&c){c.textContent=(i+1)+' / '+f.length;}i=(i+1)%%f.length;}s();if(f.length>1){setInterval(s,700);}})();</script>`,
			html.EscapeString(d.AmneziaVPNLink), t("Открыть в Amnezia", "Open in Amnezia"),
			html.EscapeString(d.SubURL), html.EscapeString(note), framesJSON)
	}

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>%s — XKIT</title>
<meta name="referrer" content="no-referrer">
<style>%s</style></head>
<body><main>
<header><div role="img" aria-label="XKIT" class="logo"></div><small>PANEL</small>
<button id="theme" aria-label="%s"><svg class="sun" viewBox="0 0 24 24"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/></svg><svg class="moon" viewBox="0 0 24 24"><path d="M21 13A9 9 0 0111 3a9 9 0 1010 10Z"/></svg></button></header>
<article>
<div class="row"><h1>%s</h1><span class="status%s">%s</span></div>
<div class="identity">%s · %s</div>
<div class="stats">
<div class="row"><span class="label"><svg viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="16" rx="3"/><path d="M7 3v4m10-4v4M3 10h18"/></svg>%s</span><strong>%s<small>%s</small></strong></div>
<div class="row"><span class="label"><svg viewBox="0 0 24 24"><path d="M7 20V4L3 8m4-4 4 4m6-4v16l-4-4m4 4 4-4"/></svg>%s</span><strong>%s / %s</strong></div>
%s</div>
<figure>%s<input id="url" readonly aria-label="%s" value="%s"></figure>
<button id="copy"><svg viewBox="0 0 24 24"><rect x="8" y="8" width="13" height="13" rx="3"/><path d="M15 5a2 2 0 00-2-2H5a2 2 0 00-2 2v8a2 2 0 002 2"/></svg><span aria-live="polite">%s</span></button>
<details><summary>%s<svg viewBox="0 0 24 24"><path d="m6 9 6 6 6-6"/></svg></summary>
<ol><li>%s</li><li>%s</li><li>%s</li></ol></details></article>
<div class="card"><div class="section-title" id="country-title"> %s</div><div class="muted" style="margin-bottom:.5rem">%s</div>
<select id="country-sel" aria-labelledby="country-title" onchange="saveCountry(this.value)" style="width:100%%;padding:.5rem;border-radius:8px;background:var(--bg);color:var(--text);border:1px solid var(--border);font-size:.9rem"><option>…</option></select>
<div id="country-msg" class="muted" style="margin-top:.4rem;font-size:.8rem"></div></div>
%s
%s
<div class="card"><div class="section-title">%s</div>%s</div>
<div class="card"><div class="section-title">%s</div><div class="muted" style="margin-bottom:.5rem">%s</div>%s</div>
<footer>XKIT Panel · %s</footer></main>
<div class="toast" id="toast" role="status" aria-live="polite"></div>
<script>
const root=document.documentElement,field=document.getElementById('url');
root.dataset.theme=matchMedia('(prefers-color-scheme: light)').matches?'light':'dark';
document.getElementById('theme').onclick=()=>root.dataset.theme=root.dataset.theme==='dark'?'light':'dark';
field.onclick=()=>field.select();
document.getElementById('copy').onclick=()=>copyText(field.value);
let toastTimer;
async function copyText(text){
  let ok=false;
  try{await navigator.clipboard.writeText(text);ok=true;}
  catch{
    const area=document.createElement('textarea');area.value=text;area.style.position='fixed';area.style.opacity='0';document.body.appendChild(area);
    try{area.select();ok=document.execCommand('copy');}catch{}finally{area.remove();}
  }
  const msg=document.getElementById('toast');
  msg.textContent=ok?'%s':'%s';msg.classList.add('show');
  clearTimeout(toastTimer);toastTimer=setTimeout(()=>msg.classList.remove('show'),2200);
}
var SUB_COUNTRY_URL=location.pathname.replace(/\/$/,'')+'/country';
var SUB_ADSBLOCK_URL=location.pathname.replace(/\/$/,'')+'/ads-block';
function loadCountry(){
  fetch(SUB_COUNTRY_URL).then(r=>r.json()).then(d=>{
    var sel=document.getElementById('country-sel');
    sel.replaceChildren(new Option('Any — '+(root.lang==='en'?'best node':'лучшая нода'),'any'));
    (d.available||[]).forEach(c=>sel.add(new Option(c.country,c.country)));
    sel.value=d.country||'any';
  }).catch(()=>{});
}
function saveCountry(c){
  var msg=document.getElementById('country-msg');
  fetch(SUB_COUNTRY_URL,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({country:c})}).then(r=>{
    if(r.ok){msg.style.color='var(--ok)';msg.textContent=document.documentElement.lang==='en'?'✓ Applied. Refresh subscription in your app.':'✓ Применено. Обновите подписку в приложении.';setTimeout(()=>location.reload(),1200);}
    else{r.text().then(t=>{msg.style.color='#f85149';msg.textContent=t;});}
  });
}
loadCountry();
async function saveAdsBlock(level){
  const sel=document.getElementById('ads-sel'),msg=document.getElementById('ads-msg');
  if(sel.disabled)return;
  const en=document.documentElement.lang==='en';
  sel.disabled=true;msg.style.color='';msg.textContent=en?'Saving…':'Сохранение…';
  let saved=false,applied=false;
  try{
    const r=await fetch(SUB_ADSBLOCK_URL,{method:'POST',redirect:'error',headers:{'Content-Type':'application/json'},body:JSON.stringify({level:Number(level)})});
    const d=await r.json();
    saved=r.ok&&d.ok===true&&d.level===Number(level);
    applied=saved&&d.applied===true;
  }catch{}
  // A read can confirm the preset, never its application by the master.
  if(!saved){
    try{
      const r=await fetch(SUB_ADSBLOCK_URL,{cache:'no-store',redirect:'error'});
      const d=await r.json();
      if(r.ok&&[0,1,2].includes(d.level)){
        sel.value=String(d.level);sel.setAttribute('data-prev',sel.value);saved=d.level===Number(level);
      }
    }catch{sel.value=sel.getAttribute('data-prev')||'0'}
  }
  if(saved)sel.setAttribute('data-prev',level);
  if(applied){
    msg.style.color='var(--ok)';msg.textContent=en?'✓ Applied on master. Refresh subscription / Happ link.':'✓ Применено на мастере. Обновите подписку / ссылку Happ.';
    setTimeout(()=>location.reload(),1200);
  }else{
    msg.style.color='var(--bad)';
    msg.textContent=saved?(en?'Saved. Application not confirmed. Reload this page before updating Happ.':'Сохранено. Применение не подтверждено. Перед обновлением Happ перезагрузите страницу.'):(en?'Change not confirmed. Check the setting.':'Изменение не подтверждено. Проверьте настройку.');
    sel.disabled=false;
  }
}
</script></body></html>`,
		t("ru", "en"), html.EscapeString(d.Name), pageCSS,
		t("Сменить тему", "Switch theme"), t("Подписка", "Subscription"), state, status, html.EscapeString(d.Name), html.EscapeString(d.Domain),
		t("Действует до", "Valid until"), expiry, remaining, t("Трафик", "Traffic"), used, quota, trafficBar,
		qrBlock, t("URL подписки (автообновление)", "Subscription URL (auto-update)"), html.EscapeString(d.SubURL), t("Скопировать ссылку", "Copy link"),
		t("Как подключиться", "How to connect"), t("Скопируйте ссылку на подписку.", "Copy the subscription link."),
		t("В приложении нажмите «+» и выберите импорт из буфера обмена.", "Tap + in your app and import from the clipboard."),
		t("Выберите профиль и нажмите «Подключить».", "Select the profile and tap Connect."),
		t("Страна выхода", "Exit country"), t("Any — лучшая нода автоматически. Смена страны применяется сразу; обновите подписку в приложении.", "Any — best node automatically. Country change applies instantly; refresh the subscription in your app."),
		adsCard,
		amneziaCard,
		t("Ссылки для импорта", "Import links"), linksHTML,
		t("Приложения", "Apps"), t("Установите приложение и импортируйте ссылку или сканируйте QR:", "Install an app and import the link or scan the QR:"), appsHTML,
		html.EscapeString(d.Domain), t("Скопировано", "Copied"), t("Не удалось скопировать. Выделите текст вручную.", "Copy failed. Select the text manually."))
}

// linkLabel — человекочитаемое имя ссылки из remark (#фрагмент) или протокола.
// УРОК (владелец): «просто подписи Профиль 2/3/4» — непонятно. Показываем протокол+страну.
func linkLabel(link string, idx int, en bool) string {
	// remark после # (URL-encoded): "ProtoTest [NL] (vless-xhttp)"
	if i := strings.Index(link, "#"); i >= 0 && i+1 < len(link) {
		if rem, err := url.PathUnescape(link[i+1:]); err == nil && rem != "" {
			// уберём имя клиента (до первого " [") — оставим страну+протокол
			if j := strings.Index(rem, " ["); j > 0 {
				rem = rem[j+1:] // "[NL] (vless-xhttp)"
			}
			rem = strings.TrimSpace(rem)
			if rem != "" {
				return rem
			}
		}
	}
	// fallback: протокол из схемы
	scheme := link
	if i := strings.Index(link, "://"); i > 0 {
		scheme = link[:i]
	}
	if scheme == "vmess" {
		// vmess: base64 JSON → ps (remark со страной) или net
		if b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(link, "vmess://")); err == nil {
			var obj map[string]any
			if jsonUnmarshal(string(b), &obj) == nil {
				if ps, _ := obj["ps"].(string); ps != "" {
					if j := strings.Index(ps, " ["); j > 0 {
						return strings.TrimSpace(ps[j+1:])
					}
					return ps
				}
				net, _ := obj["net"].(string)
				if net != "" && net != "tcp" {
					return "vmess-" + net
				}
			}
		}
	}
	if scheme != "" && scheme != link {
		return protocolName(scheme)
	}
	if en {
		return fmt.Sprintf("Server %d", idx+1)
	}
	return fmt.Sprintf("Сервер %d", idx+1)
}

// protocolName — понятное имя протокола по схеме ссылки (для ссылок без remark,
// напр. vpn:// = AmneziaWG, tg:// = Telegram MTProto). Владелец: «амнезия просто
// подписана как vpn» — нельзя показывать сырую схему.
func protocolName(scheme string) string {
	switch strings.ToLower(scheme) {
	case "vpn":
		return "AmneziaWG"
	case "tg":
		return "Telegram MTProto"
	case "vless":
		return "VLESS"
	case "vmess":
		return "VMess"
	case "trojan":
		return "Trojan"
	case "ss":
		return "Shadowsocks"
	case "hysteria2", "hy2":
		return "Hysteria2"
	case "tuic":
		return "TUIC"
	case "socks":
		return "SOCKS"
	case "http", "https":
		return "HTTP"
	}
	return scheme
}

type appLink struct{ Name, URL string }

func platformApps(platform string, en bool) []appLink {
	// Only advertise clients with a documented Android delivery path here. Other
	// clients remain compatible with proxy links, not with this package policy.
	if platform != "android" && platform != "unknown" {
		return nil
	}
	return []appLink{
		{"INCY (Android)", "https://github.com/INCY-DEV/incy-platforms/releases/latest"},
		{"Happ (Android · ProviderID)", "https://happ.info/"},
	}
}
