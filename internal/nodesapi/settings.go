package nodesapi

// settings.go — настройки и массовые операции с нодами (этап 1.4, шаг 2.7):
// priority/price/country/name/expiry/note, вкл-выкл, теги, bulk delete/enable,
// удаление истёкших. Мастер-конфиг и контроллер балансировщика — через Deps.

import (
	"context"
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

// LockNodeEdit excludes both a running DNS change and an unresolved one.
// Reconciliation and access checks must still use LockNodeChange.
func (a *API) LockNodeEdit(id string) (func(), error) {
	unlock, err := a.LockNodeChange(id)
	if err != nil {
		return nil, err
	}
	if pending, err := a.Store.PendingExitDNS(id); err != nil || pending {
		unlock()
		return nil, ErrDNSUnconfirmed
	}
	return unlock, nil
}

func (a *API) allowNodeEdits(w http.ResponseWriter, ids ...string) bool {
	for _, id := range ids {
		if pending, err := a.Store.PendingExitDNS(id); err != nil || pending {
			http.Error(w, ErrDNSUnconfirmed.Error(), http.StatusConflict)
			return false
		}
	}
	return true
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
	if req.Name != n.Name && strings.ContainsAny(req.Name, invalidNodeNameChars) {
		http.Error(w, "имя ноды содержит недопустимые символы", http.StatusBadRequest)
		return
	}
	if req.Name != "" && !a.allowNodeEdits(w, req.ID) {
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
		WHERE id=? AND (?='' OR `+store.NodeDNSWritableSQL+`)`, req.Priority, req.Price, req.Name, req.Expiry, req.Note, req.Capacity, country, countryCode, req.ID, req.Name)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if count, err := res.RowsAffected(); err != nil || count != 1 {
		if !a.allowNodeEdits(w, req.ID) {
			return
		}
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
	return a.changeEnabled(context.Background(), id, enabled, nil)
}

func (a *API) changeEnabled(ctx context.Context, id string, enabled bool, original *store.Node) (bool, error) {
	query := `UPDATE nodes SET enabled=?,
		health=CASE WHEN health='provisioning' THEN 'down' ELSE health END
		WHERE id=? AND (?=0 OR (health!='provisioning' AND NOT (health='down' AND tunnel_cfg=''))) AND ` + store.NodeDNSWritableSQL
	args := []any{enabled, id, enabled}
	if n := original; n != nil {
		// Recheck the confirmed endpoint and the reserve in the same write, not a prior COUNT.
		query += ` AND enabled=? AND name=? AND host=? AND ssh_port=? AND tunnel=? AND port=? AND tunnel_cfg=? AND expiry=?
 AND health!='provisioning' AND tunnel_cfg!='' AND NOT EXISTS (SELECT 1 FROM awg_cascades WHERE node_id=nodes.id AND enabled=1)
 AND (?=0 OR ((expiry=0 OR expiry>unixepoch()) AND (traffic_limit_gb=0 OR traffic_used_bytes*100.0 < traffic_limit_gb*1073741824.0*billing_threshold)))
 AND (?=1 OR EXISTS(SELECT 1 FROM nodes r WHERE r.id<>nodes.id AND r.enabled=1 AND r.health='alive' AND r.tunnel_cfg!='' AND (r.expiry=0 OR r.expiry>unixepoch())
 AND (r.traffic_limit_gb=0 OR r.traffic_used_bytes*100.0 < r.traffic_limit_gb*1073741824.0*r.billing_threshold)))`
		args = append(args, n.Enabled, n.Name, n.Host, n.SSHPort, n.Tunnel, n.Port, n.TunnelCfg, n.Expiry, enabled, enabled)
	}
	res, err := a.Store.DB().ExecContext(ctx, query, args...)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 1 && !enabled {
		a.Store.RevokeNodeTraffic(id)
		if ctrl := a.ctrlC(); ctrl != nil {
			ctrl.InvalidateProbe(id)
		}
	}
	return n == 1, err
}

func (a *API) afterToggle(ctx context.Context, id string, enabled, check bool) error {
	state := "выключена"
	if enabled {
		state = "включена"
	}
	a.Store.AddEvent("node_toggle", "ok", fmt.Sprintf("нода %s %s", id, state), "{}")
	if ctrl := a.ctrlC(); ctrl != nil {
		if check {
			return ctrl.SyncRulesChecked(ctx)
		}
		ctrl.SyncRulesNow(ctx)
	}
	return nil
}

func (a *API) ToggleConfirmed(ctx context.Context, n store.Node) bool {
	unlock, err := a.LockNodeEdit(n.ID)
	if err != nil {
		return false
	}
	defer unlock()
	if n.Tunnel == "awg" || a.CheckTransportChange(n.ID) != nil || !nodeInstallationReady(n.Health, n.TunnelCfg) {
		return false
	}
	if ok, err := a.changeEnabled(ctx, n.ID, !n.Enabled, &n); err != nil || !ok {
		return false
	}
	if a.afterToggle(ctx, n.ID, !n.Enabled, true) != nil {
		return false
	}
	var enabled bool
	return a.Store.DB().QueryRowContext(ctx, `SELECT enabled FROM nodes WHERE id=? AND host=? AND ssh_port=?`, n.ID, n.Host, n.SSHPort).Scan(&enabled) == nil && enabled != n.Enabled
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
		if !a.allowNodeEdits(w, body.ID) {
			return
		}
		http.Error(w, "нода ещё не подключена к мастеру", http.StatusConflict)
		return
	}
	a.afterToggle(r.Context(), body.ID, body.Enabled, false)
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
	if !a.allowNodeEdits(w, body.IDs...) {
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
	if !a.allowNodeEdits(w, body.IDs...) {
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
		} else if !a.allowNodeEdits(w, id) {
			return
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
	// The request body is not the source of the expired set.
	if !a.allowNodeEdits(w, ids...) {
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
