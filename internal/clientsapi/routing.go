package clientsapi

// routing.go — per-client роутинг (этап 1.4, шаг 2.4b): режим default/custom,
// тумблер владельца, Happ deeplink (с antifilter-инверсией), ads-block пресет.
// Логика перенесена из internal/api без изменения поведения.

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
)

// GetClientRouting — GET /api/clients/routing?email.
func (a *API) GetClientRouting(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	cl, _ := a.Store.GetClient(email)
	if cl == nil {
		http.Error(w, "client not found", 404)
		return
	}
	mode, rules, allowed := a.Store.ClientRouting(email)
	d, p, b, dip, pip, bip := routing.MergedRulesBase(mode, toRoutingRules(rules), a.routingBase())
	httpx.WriteJSON(w, map[string]any{
		"mode": mode, "rules": rules, "allowed": allowed,
		"default": map[string]any{
			"direct_sites": routing.DefaultDirectSites, "proxy_sites": routing.DefaultProxySites,
			"block_sites": routing.DefaultBlockSites, "direct_ip": routing.DefaultDirectIP,
		},
		"merged":   map[string]any{"direct_sites": d, "proxy_sites": p, "block_sites": b, "direct_ip": dip, "proxy_ip": pip, "block_ip": bip},
		"deeplink": routing.HappDeeplink("XKIT "+cl.Name, d, p, b, dip, pip, bip, a.Store.DNSSettings()),
	})
}

// SetClientRouting — POST /api/clients/routing {email, mode, rules}.
func (a *API) SetClientRouting(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string              `json:"email"`
		Mode  string              `json:"mode"`
		Rules routing.CustomRules `json:"rules"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		http.Error(w, "email required", 400)
		return
	}
	cl, _ := a.Store.GetClient(body.Email)
	if cl == nil {
		http.Error(w, "client not found", 404)
		return
	}
	// если владелец запретил кастом — клиент не может включить custom
	_, _, allowed := a.Store.ClientRouting(body.Email)
	if body.Mode == "custom" && !allowed {
		http.Error(w, "кастомный роутинг запрещён владельцем", http.StatusForbidden)
		return
	}
	if body.Mode != "default" && body.Mode != "custom" {
		body.Mode = "default"
	}
	if err := a.Store.SetClientRouting(body.Email, body.Mode, toStoreRules(body.Rules)); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.AddEvent("routing", "ok", "роутинг "+body.Email+" → "+body.Mode, "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "mode": body.Mode})
}

// SetAllowRouting — POST /api/clients/routing/allow {email, allow}.
func (a *API) SetAllowRouting(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
		Allow bool   `json:"allow"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		http.Error(w, "email required", 400)
		return
	}
	if err := a.Store.SetAllowCustomRouting(body.Email, body.Allow); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	// если запретили — сбросим mode в default
	if !body.Allow {
		a.Store.SetClientRouting(body.Email, "default", store.CustomRules{})
	}
	a.Store.AddEvent("routing", "ok", "кастом роутинг "+body.Email+" разрешён="+boolStr(body.Allow), "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "allow": body.Allow})
}

// RoutingDeeplink — GET /api/clients/routing/deeplink?email.
func (a *API) RoutingDeeplink(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	cl, _ := a.Store.GetClient(email)
	if cl == nil {
		http.Error(w, "client not found", 404)
		return
	}
	mode, rules, _ := a.Store.ClientRouting(email)
	d, p, b, dip, pip, bip := routing.MergedRulesBase(mode, toRoutingRules(rules), a.routingBase())
	link := routing.HappDeeplink("XKIT "+cl.Name, d, p, b, dip, pip, bip, a.Store.DNSSettings())
	// antifilter: инверсия Happ (GlobalProxy=false) + always-правила владельца
	var n int
	a.Store.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE enabled=1`).Scan(&n)
	if af := a.afRules(n > 0); af != nil {
		link = routing.AntifilterHappDeeplink("XKIT "+cl.Name, af.DirectSites, af.ProxySites, nil, af.DirectIP, af.ProxyIP, nil, a.Store.DNSSettings())
	}
	httpx.WriteJSON(w, map[string]any{"deeplink": link})
}

// GetClientAdsBlock — GET /api/clients/ads-block?email.
func (a *API) GetClientAdsBlock(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	cl, _ := a.Store.GetClient(email)
	if cl == nil {
		http.Error(w, "client not found", 404)
		return
	}
	httpx.WriteJSON(w, map[string]any{"email": email, "level": a.Store.AdsBlock(email)})
}

// SetClientAdsBlock — POST /api/clients/ads-block {email, level}; фиксированный
// пресет, подписка читает его при следующем запросе.
func (a *API) SetClientAdsBlock(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
		Level int    `json:"level"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" || body.Level < 0 || body.Level > 2 {
		http.Error(w, "email и level 0..2 обязательны", 400)
		return
	}
	cl, _ := a.Store.GetClient(body.Email)
	if cl == nil {
		http.Error(w, "client not found", 404)
		return
	}
	if err := a.Store.SetAdsBlock(body.Email, body.Level); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	// общий с публичным путём хвост: sync + аудит (recordAdsBlockChange).
	a.recordAdsBlockChange(r.Context(), body.Email, body.Level, "admin")
	httpx.WriteJSON(w, map[string]any{"ok": true, "level": body.Level})
}

// PublicClientAdsBlock — публичный API блокировки рекламы по subId (как country):
// GET /<prefix>/<subId>/ads-block → {level}
// POST {level} — клиент меняет пресет (0..2). Тот же Store-механизм и общий
// recordAdsBlockChange (sync+event), что у админки; no-op при том же уровне —
// без лишнего rebuild. Идентификация ТОЛЬКО по subId включённой подписки;
// email/идентификатор из payload не доверяется. Запись — атомарный CAS по
// email+sub_id+enabled+ads_block=cur (старый/переработанный аккаунт не мутирует).
// Content-Type обязан быть application/json (анти cross-origin simple POST);
// per-client cooldown (adsCooldownAllow) без связи со country_changed_at.
func (a *API) PublicClientAdsBlock(w http.ResponseWriter, r *http.Request, subID string) {
	var email string
	var cur int
	var adsChanged int64
	err := a.Store.DB().QueryRow(`SELECT email,ads_block,ads_changed_at FROM clients WHERE sub_id=? AND enabled=1`, subID).Scan(&email, &cur, &adsChanged)
	if err != nil {
		http.Error(w, "not found", 404)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store") // уровень мог измениться — не кешировать
	if r.Method == http.MethodGet {
		json.NewEncoder(w).Encode(map[string]any{"level": cur})
		return
	}
	if r.Method == http.MethodPost {
		if !requireJSONContentType(r) {
			http.Error(w, "Content-Type: application/json required", http.StatusUnsupportedMediaType)
			return
		}
		// *int: отсутствующий/null level — невалидный (не трактуем как 0).
		var body struct {
			Level *int `json:"level"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Level == nil {
			http.Error(w, "level 0..2 required", 400)
			return
		}
		lv := *body.Level
		if lv < 0 || lv > 2 {
			http.Error(w, "level 0..2", 400)
			return
		}
		// no-op на том же уровне — без пересборки, без события, без cooldown.
		if lv == cur {
			json.NewEncoder(w).Encode(map[string]any{"ok": true, "level": cur})
			return
		}
		// per-client cooldown (ads_changed_at, миграция 045) — анти-дёрганье
		// уровней → лишние глобальные rebuild. Не country_changed_at.
		const adsMinInterval = 10
		if adsChanged > 0 && time.Now().Unix()-adsChanged < adsMinInterval {
			http.Error(w, "слишком частая смена уровня", http.StatusTooManyRequests)
			return
		}
		// Атомарный CAS: email+sub_id+enabled+ads_block=cur AND cooldown. Между
		// SELECT и UPDATE строку могли отключить/переработать/изменить уровень —
		// predicate не даст мутировать чужому аккаунту; ads_block=cur+cooldown
		// ловят конкурирующую смену и race. applied=false при победе cooldown
		// или stale → 409 (клиент перечитает GET).
		applied, err := a.Store.SetAdsBlockCAS(email, subID, cur, lv, adsMinInterval)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		if !applied {
			http.Error(w, "stale", http.StatusConflict)
			return
		}
		a.recordAdsBlockChange(r.Context(), email, lv, "subscription")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "level": lv})
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// routingBase — базовый набор владельца из БД.
func (a *API) routingBase() routing.BaseRules {
	dr := a.Store.DefaultRouting()
	return routing.BaseRules{DirectSites: dr.DirectSites, ProxySites: dr.ProxySites, BlockSites: dr.BlockSites,
		DirectIP: dr.DirectIP, ProxyIP: dr.ProxyIP, BlockIP: dr.BlockIP}
}

func toRoutingRules(r store.CustomRules) routing.CustomRules {
	return routing.CustomRules{DirectSites: r.DirectSites, ProxySites: r.ProxySites, BlockSites: r.BlockSites,
		DirectIP: r.DirectIP, ProxyIP: r.ProxyIP, BlockIP: r.BlockIP}
}

func toStoreRules(r routing.CustomRules) store.CustomRules {
	return store.CustomRules{DirectSites: r.DirectSites, ProxySites: r.ProxySites, BlockSites: r.BlockSites,
		DirectIP: r.DirectIP, ProxyIP: r.ProxyIP, BlockIP: r.BlockIP}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
