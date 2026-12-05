// Package systemapi — версии компонентов и перезапуск сервисов (этап 1.4,
// шаг 2.5). Логика перенесена из internal/api без изменения поведения;
// изменяемые зависимости (xray-клиент, восстановление inbound) передаются
// функциями — они ставятся в рантайме.
package systemapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
)

// API — обработчики системного домена.
type API struct {
	Store           *store.Store
	Version         string
	RestartXray     func()
	XrayReconnect   func()
	RestoreInbounds func()

	// systemctl — инъекция перезапуска юнита: в тестах подменяется, чтобы
	// прогон не дёргал реальный systemd на хосте.
	systemctl func(unit string)
}

// Deps — зависимости домена.
type Deps struct {
	Store           *store.Store
	Version         string
	RestartXray     func()
	XrayReconnect   func()
	RestoreInbounds func()
}

// New — конструктор.
func New(d Deps) *API {
	a := &API{Store: d.Store, Version: d.Version, RestartXray: d.RestartXray,
		XrayReconnect: d.XrayReconnect, RestoreInbounds: d.RestoreInbounds}
	a.systemctl = func(unit string) { exec.Command("systemctl", "restart", unit).Run() }
	return a
}

// restartUnit — перезапуск systemd-юнита через подменяемую systemctl.
func (a *API) restartUnit(unit string) {
	if a.systemctl == nil {
		return
	}
	a.systemctl(unit)
}

// ComponentVersion — версия компонента для UI Настроек.
type ComponentVersion struct {
	Name     string `json:"name"`
	Current  string `json:"current"`
	Latest   string `json:"latest"`
	Update   bool   `json:"update_available"`
	Critical string `json:"critical_note"`
}

// Versions — GET /api/system/versions: текущие + последние доступные версии.
func (a *API) Versions(w http.ResponseWriter, r *http.Request) {
	var comps []ComponentVersion
	// nginx
	ngCur := ExtractVer(CmdOut("nginx", "-v"))
	ngLatest := NginxLatestStable()
	comps = append(comps, ComponentVersion{
		Name: "nginx", Current: ngCur, Latest: ngLatest,
		Update:   ngLatest != "" && ngCur != ngLatest,
		Critical: NginxCriticalNote(ngCur),
	})
	// xray
	xrCur := ExtractVer(CmdOut("/usr/local/bin/xray", "version"))
	xrLatest := GitHubLatest("XTLS/Xray-core")
	comps = append(comps, ComponentVersion{Name: "xray", Current: xrCur, Latest: xrLatest, Update: xrLatest != "" && xrCur != xrLatest})
	// панель
	comps = append(comps, ComponentVersion{Name: "xkit-panel", Current: a.Version, Latest: "", Update: false})
	// hysteria2: standalone-бинарь если стоит, иначе внутри xray (наш дефолт)
	comps = append(comps, HysteriaComponent(xrCur, xrLatest))
	// AmneziaWG: встроена в панель как библиотека amneziawg-go — отдельного бинаря нет
	comps = append(comps, AWGComponent())
	httpx.WriteJSON(w, map[string]any{"components": comps, "checked_at": time.Now().Unix()})
}

// HysteriaComponent — версия hysteria: standalone hysteria-server если развёрнут,
// иначе hysteria2 живёт внутри xray-core (версия = версия xray, с пометкой).
func HysteriaComponent(xrayCur, xrayLatest string) ComponentVersion {
	if p, err := exec.LookPath("hysteria-server"); err == nil {
		cur := ExtractVer(CmdOut(p, "version"))
		latest := GitHubLatest("apernet/hysteria")
		return ComponentVersion{Name: "hysteria", Current: cur, Latest: latest, Update: latest != "" && cur != latest}
	}
	return ComponentVersion{
		Name: "hysteria2 (via xray)", Current: xrayCur, Latest: xrayLatest,
		Update: false, // обновляется вместе с xray — отдельной кнопки нет
	}
}

// AWGComponent — AmneziaWG встроен в панель (amneziawg-go/v3), current из go.mod
// через BuildInfo; latest — из тегов GitHub (релизов у репозитория нет).
func AWGComponent() ComponentVersion {
	cur := ""
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range bi.Deps {
			if dep.Path == "github.com/amnezia-vpn/amneziawg-go/v3" {
				cur = strings.TrimPrefix(dep.Version, "v")
				break
			}
		}
	}
	latest := GitHubLatestTag("amnezia-vpn/amneziawg-go")
	return ComponentVersion{
		Name: "AmneziaWG (встроена)", Current: cur, Latest: latest,
		Update: latest != "" && cur != "" && cur != latest,
	}
}

// CmdOut — вывод команды (trim), пустая строка при ошибке без вывода.
func CmdOut(name string, args ...string) string {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// ExtractVer — числовая версия из строки вида «nginx/1.30.7» или «Xray 26.11.9».
func ExtractVer(s string) string {
	for _, f := range strings.Fields(s) {
		f = strings.TrimPrefix(f, "nginx/")
		if len(f) > 0 && f[0] >= '0' && f[0] <= '9' && strings.Contains(f, ".") {
			return strings.Split(f, " ")[0]
		}
	}
	return s
}

// NginxLatestStable — stable-версия с nginx.org (не mainline: репо nginx.org
// ставит stable, иначе UI вечно просит недоступное обновление).
func NginxLatestStable() string {
	out, err := exec.Command("bash", "-c", `curl -fsSL --max-time 8 https://nginx.org/en/download.html 2>/dev/null | tr '\n' ' ' | grep -oE 'Stable version.{0,400}' | grep -oE 'nginx-[0-9]+\.[0-9]+\.[0-9]+' | head -1`).Output()
	if err != nil || len(out) == 0 {
		return ""
	}
	return strings.TrimPrefix(strings.TrimSpace(string(out)), "nginx-")
}

// NginxCriticalNote — предупреждение об NGINX2Root (18.11.2026): фикс в
// 1.30.7 stable / 1.31.9 mainline.
func NginxCriticalNote(cur string) string {
	if cur == "" {
		return ""
	}
	parts := strings.Split(cur, ".")
	if len(parts) < 3 {
		return ""
	}
	// Разбор числового префикса версии: релизы из кастомных репозиториев имеют
	// суффиксы — 1.31.9-custom, 1.30.7+deb. Строгий util.AtoiSafe давал ложное
	// «УЯЗВИМ» для пропатченной версии, поэтому здесь ведущие цифры части.
	major, minor, patch := VersionNum(parts[0]), VersionNum(parts[1]), VersionNum(parts[2])
	if major == 1 {
		if minor == 30 && patch < 7 {
			return "УЯЗВИМ: NGINX2Root (CVSS 9.2, RCE). Обновите до 1.30.7+"
		}
		if minor == 31 && patch < 9 {
			return "УЯЗВИМ: NGINX2Root. Обновите до 1.31.9+"
		}
		if minor < 30 {
			return "УЯЗВИМ: старая ветка nginx, NGINX2Root не исправлен. Обновите до 1.30.7+"
		}
	}
	return ""
}

// versionNum — ведущие цифры строки части версии: «9-custom»→9, «rc»→0.
func VersionNum(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}

// GitHubLatest — последний релиз репозитория (тег без префиксов v/ и app/).
func GitHubLatest(repo string) string {
	out, err := exec.Command("bash", "-c", fmt.Sprintf("curl -fsSL --max-time 8 https://api.github.com/repos/%s/releases/latest 2>/dev/null | grep -oE '\"tag_name\": *\"[^\"]+\"' | head -1 | sed 's/.*\"\\([^\"]*\\)\"/\\1/'", repo)).Output()
	if err != nil {
		return ""
	}
	// apernet/hysteria теги вида app/v2.14.0 — срезаем и префикс app/
	return strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(string(out)), "app/"), "v")
}

// ghTagCache — кеш последнего тега на 5 минут.
var ghTagCache struct {
	sync.Mutex
	m map[string]ghTagEntry
}

type ghTagEntry struct {
	tag string
	ts  time.Time
}

// GitHubLatestTag — последний тег репозитория без GitHub-релизов
// (amneziawg-go публикует только теги). Кеш 5 мин.
func GitHubLatestTag(repo string) string {
	ghTagCache.Lock()
	if ghTagCache.m == nil {
		ghTagCache.m = map[string]ghTagEntry{}
	}
	if e, ok := ghTagCache.m[repo]; ok && time.Since(e.ts) < 5*time.Minute {
		ghTagCache.Unlock()
		return e.tag
	}
	ghTagCache.Unlock()
	out, err := exec.Command("bash", "-c", fmt.Sprintf("curl -fsSL --max-time 8 'https://api.github.com/repos/%s/tags?per_page=1' 2>/dev/null | grep -oE '\"name\": *\"[^\"]+\"' | head -1 | sed 's/.*\"\\([^\"]*\\)\"/\\1/'", repo)).Output()
	tag := ""
	if err == nil {
		tag = strings.TrimPrefix(strings.TrimSpace(string(out)), "v")
	}
	if tag != "" {
		ghTagCache.Lock()
		ghTagCache.m[repo] = ghTagEntry{tag: tag, ts: time.Now()}
		ghTagCache.Unlock()
	}
	return tag
}

// Restart — POST /api/system/restart {service}: panel|xray|nginx|all.
func (a *API) Restart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Service string `json:"service"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	svc := req.Service
	allowed := map[string]string{"panel": "xkit-panel", "xray": "xray", "nginx": "nginx"}
	if svc == "all" {
		// перезапуск всех: nginx, xray, panel (panel последним)
		go func() {
			time.Sleep(500 * time.Millisecond)
			a.restartUnit("nginx")
			if a.RestartXray != nil {
				a.RestartXray()
			}
			time.Sleep(1 * time.Second)
			a.restartUnit("xkit-panel")
		}()
		a.Store.AddEvent("system", "ok", "перезапущены все сервисы", "{}")
		httpx.WriteJSON(w, map[string]any{"ok": true, "restarting": "all"})
		return
	}
	unit, ok := allowed[svc]
	if !ok {
		http.Error(w, "сервис: panel|xray|nginx|all", 400)
		return
	}
	go func() {
		time.Sleep(500 * time.Millisecond)
		a.restartUnit(unit)
		// УРОК (QA): рестарт xray убивает горячие preset-inbound — восстановить из БД.
		if svc == "xray" {
			time.Sleep(3 * time.Second)
			if a.XrayReconnect != nil {
				a.XrayReconnect()
			}
			if a.RestoreInbounds != nil {
				a.RestoreInbounds()
			}
		}
	}()
	a.Store.AddEvent("system", "ok", "перезапущен "+svc, "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "restarting": svc})
}
