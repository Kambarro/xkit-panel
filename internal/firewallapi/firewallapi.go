// Package firewallapi — порты панели и сверка UFW.
package firewallapi

import (
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/kambarro/xkit-panel/internal/firewall"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
)

// API — обработчики домена firewall.
type API struct {
	Store         *store.Store
	DispatcherTag string
	Owner         func(*http.Request) bool
	InstalledSSH  func() string
}

type Deps = API

func New(d Deps) *API { return &d }

// NeededPorts — только для отображения. Сверка не допускает неполного плана.
func (a *API) NeededPorts() map[int]string { p, _ := a.ports(); return p }
func (a *API) ports() (map[int]string, error) {
	if a.Store == nil || a.Store.DB() == nil {
		return nil, errors.New("БД недоступна")
	}
	needed := map[int]string{}
	add := func(port int, proto string) {
		if prior := needed[port]; prior != "" && prior != proto {
			proto = firewall.Both
		}
		needed[port] = proto
	}
	ibs, err := a.Store.AllInbounds()
	if err != nil {
		return nil, errors.New("не удалось прочитать inbounds")
	}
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
		add(ib.Port, proto)
	}
	var port, enabled int
	if err := a.Store.DB().QueryRow(`SELECT port,enabled FROM awg_server WHERE id=1`).Scan(&port, &enabled); err != nil || enabled < 0 || enabled > 1 {
		return nil, errors.New("не удалось прочитать awg_server")
	}
	if enabled == 1 {
		add(port, "udp")
	}
	for p := range needed {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("некорректный порт в БД: %d", p)
		}
	}
	return needed, nil
}

func (a *API) plan() (map[int]string, int, error) {
	needed, err := a.ports()
	if err != nil {
		return nil, 0, err
	}
	var v string
	err = a.Store.DB().QueryRow(`SELECT value FROM settings WHERE key='ssh_port'`).Scan(&v)
	var installed string
	if a.InstalledSSH != nil {
		installed = a.InstalledSSH()
	}
	if errors.Is(err, sql.ErrNoRows) {
		v, err = installed, nil
	} else if err == nil && installed != "" && installed != v {
		return nil, 0, errors.New("SSH-порт установки не совпадает с БД")
	}

	p, e := strconv.Atoi(v)
	if err != nil || e != nil || p < 1 || p > 65535 || v != strconv.Itoa(p) {
		return nil, 0, errors.New("не удалось определить SSH-порт мастера")
	}
	return needed, p, nil
}

// Экземпляр API создаётся на запрос. Сериализуем и чтение плана, и запись,
// иначе запоздалый toggle может удалить порты уже включённого протокола.
var syncMu sync.Mutex

func (a *API) sync(cleanLegacy, repair bool) (map[int]string, firewall.Snapshot, error) {
	syncMu.Lock()
	defer syncMu.Unlock()
	needed, ssh, err := a.plan()
	if err != nil {
		return nil, firewall.Snapshot{}, err
	}
	if repair {
		includeSite(needed)
		state, e := firewall.Inspect()
		if e != nil {
			return nil, state, e
		}
		if safe, issue := state.Audit(needed, ssh); issue != nil && !safe {
			return nil, state, issue
		}
	}
	state, err := firewall.Reconcile(needed, ssh, cleanLegacy)
	if err == nil && repair {
		_, err = state.Audit(needed, ssh)
	}
	return needed, state, err
}

func (a *API) automatic(cleanLegacy bool) error {
	_, _, err := a.sync(cleanLegacy, false)
	if err != nil && a.Store != nil && a.Store.DB() != nil {
		a.Store.AddEvent("firewall", "warn", "sync UFW: "+err.Error(), "{}")
	}
	return err
}
func (a *API) Sync() error { return a.automatic(false) }
func (a *API) Init() error { return a.automatic(true) }

func failure(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	httpx.WriteJSON(w, map[string]any{"ok": false, "error": err.Error(), "status": err.Error()})
}

func (a *API) Status(w http.ResponseWriter, r *http.Request) {
	needed, _, err := a.plan()
	if err != nil {
		failure(w, 500, err)
		return
	}
	state, err := firewall.Inspect()
	if err != nil {
		failure(w, 503, err)
		return
	}
	type portView struct {
		Port  int    `json:"port"`
		Proto string `json:"proto"`
	}
	ports := []portView{}
	for _, p := range slices.Sorted(maps.Keys(needed)) {
		for _, single := range strings.Split(needed[p], ",") {
			ports = append(ports, portView{p, single})
		}
	}
	httpx.WriteJSON(w, map[string]any{"status": state.Status, "auto_ports": state.AutoPorts(), "needed": ports})
}

func (a *API) SyncNow(w http.ResponseWriter, r *http.Request) {
	if a.Owner == nil || !a.Owner(r) {
		failure(w, 403, errors.New("нужна сессия владельца"))
		return
	}
	prefix := ""
	if strings.HasSuffix(r.URL.Path, "/doctor/fix") {
		prefix = "Доктор: "
	}
	needed, state, err := a.sync(true, true)
	if err != nil {
		if a.Store != nil && a.Store.DB() != nil {
			a.Store.AddEvent("firewall", "warn", prefix+"sync UFW: "+err.Error(), "{}")
		}
		failure(w, 503, err)
		return
	}
	a.Store.AddEvent("firewall", "ok", prefix+"UFW синхронизирован с активными протоколами", "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "needed": needed, "auto_ports": state.AutoPorts(), "output": "UFW синхронизирован"})
}
