// Package firewallapi — порты, которые панель держит открытыми, и сверка UFW
// (этап 1.4, шаг 2.6). Логика перенесена из internal/api без изменения
// поведения; тег служебного диспетчера передаётся из api (единый источник).
package firewallapi

import (
	"net/http"
	"strconv"

	"github.com/kambarro/xkit-panel/internal/firewall"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
)

// API — обработчики домена firewall.
type API struct {
	Store         *store.Store
	DispatcherTag string
}

// Deps — зависимости домена.
type Deps struct {
	Store         *store.Store
	DispatcherTag string
}

// New — конструктор.
func New(d Deps) *API { return &API{Store: d.Store, DispatcherTag: d.DispatcherTag} }

// atoiDefaultPort — порт из настройки с дефолтом и игнором мусора.
func atoiDefaultPort(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return def
}

func (a *API) NeededPorts() map[int]string {
	needed := map[int]string{}
	if ibs, err := a.Store.AllInbounds(); err == nil {
		for _, ib := range ibs {
			if !ib.Enabled || ib.Tag == "api-in" || ib.Tag == "api" || ib.Tag == a.DispatcherTag {
				continue
			}
			// маскировка: hidden-протоколы за 443 — свой порт наружу НЕ открываем
			if ib.Hidden {
				continue
			}
			// hysteria2 — udp, остальные xray inbound — tcp
			proto := "tcp"
			if ib.Protocol == "hysteria2" || ib.Protocol == "hysteria" {
				proto = "udp"
			}
			needed[ib.Port] = proto
		}
	}
	// AWG сервер (udp)
	if a.Store.DB() != nil {
		var port int
		var enabled int
		if err := a.Store.DB().QueryRow(`SELECT port,enabled FROM awg_server LIMIT 1`).Scan(&port, &enabled); err == nil && enabled == 1 && port > 0 {
			needed[port] = "udp"
		}
	}
	// MTProto FakeTLS (tcp) — Web Proxy за nginx 443, отдельный порт не нужен
	if a.Store.GetSetting("tg_mtproto_enabled", "0") == "1" {
		if p := atoiDefaultPort(a.Store.GetSetting("tg_mtproto_port", "8449"), 8449); p > 0 {
			needed[p] = "tcp"
		}
	}
	return needed
}

func (a *API) Sync() {
	if err := firewall.Sync(a.NeededPorts(), a.sshPort()); err != nil {
		a.Store.AddEvent("firewall", "warn", "sync UFW: "+err.Error(), "{}")
	}
}

// sshPort — SSH-порт мастера из БД (settings.ssh_port).
// main.go при старте копирует из /var/lib/xkit-panel/ssh_port → settings.
func (a *API) sshPort() int {
	v := a.Store.GetSetting("ssh_port", "")
	if v != "" {
		if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
			return p
		}
	}
	return 22
}

func (a *API) Init() {
	firewall.EnsureBase(a.sshPort())
	firewall.CleanupLegacy(a.NeededPorts(), a.sshPort())
	a.Sync()
}

func (a *API) Status(w http.ResponseWriter, r *http.Request) {
	needed := a.NeededPorts()
	type portView struct {
		Port  int    `json:"port"`
		Proto string `json:"proto"`
	}
	var ports []portView
	for p, pr := range needed {
		ports = append(ports, portView{p, pr})
	}
	httpx.WriteJSON(w, map[string]any{
		"status":     firewall.Status(),
		"auto_ports": firewall.AutoPorts(),
		"needed":     ports,
	})
}

func (a *API) SyncNow(w http.ResponseWriter, r *http.Request) {
	firewall.EnsureBase(a.sshPort())
	firewall.CleanupLegacy(a.NeededPorts(), a.sshPort()) // закрыть лишние старые ALLOW-порты
	a.Sync()
	a.Store.AddEvent("firewall", "ok", "UFW синхронизирован с активными протоколами", "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "needed": a.NeededPorts(), "auto_ports": firewall.AutoPorts()})
}
