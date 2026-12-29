// Package firewallapi — порты панели и сверка UFW.
package firewallapi

import (
	"errors"
	"maps"
	"net/http"
	"slices"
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
func (a *API) NeededPorts() map[int]string {
	ports, err := a.ports()
	if err != nil {
		return nil
	}
	return ports.needed(false)
}

// Экземпляр API создаётся на запрос. Сериализуем и чтение плана, и запись,
// иначе запоздалый toggle может удалить порты уже включённого протокола.
var syncMu sync.Mutex

func (a *API) sync(cleanLegacy, repair bool) (map[int]string, firewall.Snapshot, error) {
	syncMu.Lock()
	defer syncMu.Unlock()
	needed, ssh, err := a.ufwPlan(repair)
	if err != nil {
		return nil, firewall.Snapshot{}, err
	}
	state, ssh, err := inspectPlan(needed, ssh, cleanLegacy)
	if err != nil {
		return nil, state, err
	}
	if ssh == 0 {
		return needed, state, nil
	}
	if repair {
		if safe, issue := state.Audit(needed, ssh); issue != nil && !safe {
			return nil, state, issue
		}
	}
	state, err = firewall.Reconcile(needed, ssh, cleanLegacy)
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
	needed, ssh, err := a.ufwPlan(false)
	if err != nil {
		failure(w, 500, err)
		return
	}
	state, _, err := inspectPlan(needed, ssh, true)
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
