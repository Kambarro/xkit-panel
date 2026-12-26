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

// Node names also appear in generated action labels. Apply the same rule on rename and add.
const invalidNodeNameChars = "'\"<>&;|`$"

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
	if req.Name != n.Name && strings.ContainsAny(req.Name, invalidNodeNameChars) {
		http.Error(w, "имя ноды содержит недопустимые символы", http.StatusBadRequest)
		return
	}
	if req.ExpiryDate != nil {
		expiry, err := NodeExpiry(*req.ExpiryDate, 0)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		req.Expiry = &expiry
	}
	if req.Capacity != nil && (*req.Capacity < 0 || *req.Capacity > 100000) {
		http.Error(w, "capacity: 0–100000", 400)
		return
	}
	var country *string
	var countryCode *uint32
	if req.Country != "" && !strings.EqualFold(req.Country, n.Country) {
		newCountry := strings.ToUpper(req.Country)
		code, err := a.Store.CountryCode(newCountry)
		if err != nil || code == 0 {
			http.Error(w, "не удалось выдать код страны", 500)
			return
		}
		country, countryCode = &newCountry, &code
	}
	// Не записывать старый снимок поверх смены SSH-порта, транспорта или состояния.
	res, err := a.Store.DB().ExecContext(r.Context(), `UPDATE nodes SET
		priority=COALESCE(?,priority),price=COALESCE(?,price),name=COALESCE(NULLIF(?,''),name),
		expiry=COALESCE(?,expiry),note=COALESCE(?,note),capacity=COALESCE(?,capacity),
		country=COALESCE(?,country),country_code=COALESCE(?,country_code),updated_at=strftime('%s','now')
		WHERE id=?`, req.Priority, req.Price, req.Name, req.Expiry, req.Note, req.Capacity, country, countryCode, req.ID)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if count, err := res.RowsAffected(); err != nil || count != 1 {
		http.Error(w, "нода не найдена", 404)
		return
	}
	n = a.getNode(req.ID)
	if n == nil {
		http.Error(w, "не удалось прочитать настройки ноды", 500)
		return
	}
	a.Store.AddEvent("node_settings", "ok", fmt.Sprintf("нода %s: priority=%d price=%.2f country=%s", n.ID, n.Priority, n.Price, n.Country), "{}")
	// смена страны → пересчитать назначения (клиенты старой страны могли потерять ноду)
	if country != nil && a.ctrlC() != nil {
		a.ctrlC().SyncRulesNow(r.Context())
	}
	// Inline saves only need editable fields. Keep the legacy reply for existing callers.
	if r.Header.Get("X-XKIT-Receipt") == "settings" {
		w.Header().Set("Cache-Control", "no-store")
		httpx.WriteJSON(w, map[string]any{"ok": true, "node": map[string]any{
			"ID": n.ID, "Name": n.Name, "Country": n.Country, "Note": n.Note,
			"Priority": n.Priority, "Price": n.Price, "Capacity": n.Capacity,
		}})
		return
	}
	httpx.WriteJSON(w, map[string]any{"ok": true, "node": n})
}

// Отключение во время установки отзывает разрешение на автовключение.
// Ни одиночное, ни массовое включение не должно открыть ноду без outbound.
func (a *API) setNodeEnabled(id string, enabled bool) (bool, error) {
	res, err := a.Store.DB().Exec(`UPDATE nodes SET enabled=?,
		health=CASE WHEN health='provisioning' THEN 'down' ELSE health END
		WHERE id=? AND (?=0 OR (health!='provisioning' AND NOT (health='down' AND tunnel_cfg='')))`, enabled, id, enabled)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 1 && !enabled {
		if ctrl := a.ctrlC(); ctrl != nil {
			ctrl.InvalidateProbe(id)
		}
	}
	return n == 1, err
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
	if changed, err := a.setNodeEnabled(body.ID, body.Enabled); err != nil {
		http.Error(w, "toggle node: "+err.Error(), 500)
		return
	} else if !changed {
		http.Error(w, "нода ещё не подключена к мастеру", http.StatusConflict)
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
	n := 0
	for _, id := range body.IDs {
		changed, err := a.setNodeEnabled(id, body.Enabled)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if changed {
			n++
		}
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
