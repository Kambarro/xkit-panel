package nodesapi

// settings.go — настройки и массовые операции с нодами (этап 1.4, шаг 2.7):
// priority/price/country/name/expiry/note, вкл-выкл, теги, bulk delete/enable,
// удаление истёкших. Мастер-конфиг и контроллер балансировщика — через Deps.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/util"
)

func (a *API) ctrlC() *balancer.Controller {
	if a.ctrl == nil {
		return nil
	}
	return a.ctrl()
}

func (a *API) getNode(id string) *store.Node {
	if a.getNodeFn == nil {
		return nil
	}
	return a.getNodeFn(id)
}

func (a *API) removeOutb(id string) {
	if a.removeOutbFn != nil {
		a.removeOutbFn(id)
	}
}

func (a *API) restart() error {
	if a.restartFn == nil {
		return nil
	}
	return a.restartFn()
}

func (a *API) Settings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID         string   `json:"id"`
		Priority   *int     `json:"priority"`
		Price      *float64 `json:"price"`
		Country    string   `json:"country"`
		Name       string   `json:"name"`
		Expiry     *int64   `json:"expiry"`      // legacy unix ts, 0 = бессрочно
		ExpiryDate *string  `json:"expiry_date"` // YYYY-MM-DD; пусто = бессрочно
		Note       *string  `json:"note"`
		Capacity   *int     `json:"capacity"` // клиентов на 100% загрузки; 0 = default_capacity
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	n := a.getNode(req.ID)
	if n == nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	if req.Priority != nil {
		n.Priority = *req.Priority
	}
	if req.Price != nil {
		n.Price = *req.Price
	}
	if req.Name != "" {
		n.Name = req.Name
	}
	if req.ExpiryDate != nil {
		expiry, err := NodeExpiry(*req.ExpiryDate, 0)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		n.Expiry = expiry
	} else if req.Expiry != nil {
		n.Expiry = *req.Expiry
	}
	if req.Note != nil {
		n.Note = *req.Note
	}
	if req.Capacity != nil {
		if *req.Capacity < 0 || *req.Capacity > 100000 {
			http.Error(w, "capacity: 0–100000", 400)
			return
		}
		n.Capacity = *req.Capacity
	}
	countryChanged := false
	if req.Country != "" && !strings.EqualFold(req.Country, n.Country) {
		newCountry := strings.ToUpper(req.Country)
		// УРОК (QA): стабильный код страны из country_codes (не выводить из нод —
		// иначе смена страны туда-обратно меняет код и ломает старые UUID клиентов).
		code, err := a.Store.CountryCode(newCountry)
		if err != nil || code == 0 {
			http.Error(w, "не удалось выдать код страны", 500)
			return
		}
		n.Country = newCountry
		n.CountryCode = code
		countryChanged = true
	}
	if err := a.Store.UpsertNode(*n); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.AddEvent("node_settings", "ok", fmt.Sprintf("нода %s: priority=%d price=%.2f country=%s", n.ID, n.Priority, n.Price, n.Country), "{}")
	// смена страны → пересчитать назначения (клиенты старой страны могли потерять ноду)
	if countryChanged && a.ctrlC() != nil {
		a.ctrlC().SyncRulesNow(r.Context())
	}
	httpx.WriteJSON(w, map[string]any{"ok": true, "node": n})
}

func (a *API) Toggle(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	n := a.getNode(body.ID)
	if n == nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	en := 0
	if body.Enabled {
		en = 1
	}
	if err := a.exec(`UPDATE nodes SET enabled=? WHERE id=?`, en, body.ID); err != nil {
		http.Error(w, "toggle node: "+err.Error(), 500)
		return
	}
	state := "выключена"
	if body.Enabled {
		state = "включена"
	}
	a.Store.AddEvent("node_toggle", "ok", fmt.Sprintf("нода %s %s", body.ID, state), "{}")
	if a.ctrlC() != nil {
		a.ctrlC().SyncRulesNow(r.Context())
	}
	httpx.WriteJSON(w, map[string]any{"ok": true, "id": body.ID, "enabled": body.Enabled})
}

func (a *API) SetTags(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID   string `json:"id"`
		Tags string `json:"tags"` // CSV: "быстрые,резерв"
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" {
		http.Error(w, "id required", 400)
		return
	}
	if err := a.Store.SetNodeTags(body.ID, body.Tags); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.AddEvent("node", "ok", "теги ноды "+body.ID+": "+body.Tags, "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "id": body.ID, "tags": a.Store.NodeTags(body.ID)})
}

func (a *API) ByTag(w http.ResponseWriter, r *http.Request) {
	tag := r.URL.Query().Get("tag")
	nodes, err := a.Store.NodesByTag(tag)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	type nv struct{ ID, Name, Country, Health string }
	var out []nv
	for _, n := range nodes {
		out = append(out, nv{n.ID, n.Name, n.Country, n.Health})
	}
	if out == nil {
		out = []nv{}
	}
	httpx.WriteJSON(w, out)
}

func (a *API) BulkDelete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.IDs) == 0 {
		http.Error(w, "ids required", 400)
		return
	}
	// удаляем ноды + их outbounds мастера + назначения
	for _, id := range body.IDs {
		a.removeOutb(id)
		// best-effort: основной BulkDeleteNodes ниже проверяет ошибку.
		_ = a.exec(`DELETE FROM assignments WHERE node_id=?`, id)
	}
	n, err := a.Store.BulkDeleteNodes(body.IDs)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.restart()
	a.Store.AddEvent("node", "ok", fmt.Sprintf("bulk удалено %d нод", n), "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "deleted": n})
}

func (a *API) BulkEnable(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs     []string `json:"ids"`
		Enabled bool     `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.IDs) == 0 {
		http.Error(w, "ids required", 400)
		return
	}
	n, err := a.Store.SetNodesEnabled(body.IDs, body.Enabled)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.AddEvent("node", "ok", fmt.Sprintf("bulk %d нод enabled=%v", n, body.Enabled), "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "changed": n})
}

func (a *API) DeleteExpired(w http.ResponseWriter, r *http.Request) {
	expired, err := a.Store.ExpiredNodes(util.NowUnix())
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	var ids []string
	for _, n := range expired {
		ids = append(ids, n.ID)
	}
	if len(ids) == 0 {
		httpx.WriteJSON(w, map[string]any{"ok": true, "deleted": 0})
		return
	}
	for _, id := range ids {
		a.removeOutb(id)
		// best-effort: BulkDeleteNodes ниже отрабатывает основную ошибку.
		_ = a.exec(`DELETE FROM assignments WHERE node_id=?`, id)
	}
	n, _ := a.Store.BulkDeleteNodes(ids)
	a.restart()
	a.Store.AddEvent("node", "ok", fmt.Sprintf("удалено %d истёкших нод", n), "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "deleted": n})
}
