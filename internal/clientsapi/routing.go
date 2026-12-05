package clientsapi

// routing.go — per-client роутинг (этап 1.4, шаг 2.4b): режим default/custom,
// тумблер владельца, Happ deeplink (с antifilter-инверсией), ads-block пресет.
// Логика перенесена из internal/api без изменения поведения.

import (
	"encoding/json"
	"fmt"
	"net/http"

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
	if ctrl := a.ctrlC(); ctrl != nil {
		ctrl.SyncRulesNow(r.Context())
	}
	a.Store.AddEvent("ads_block", "ok", fmt.Sprintf("%s: реклама preset=%d", body.Email, body.Level), "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "level": body.Level})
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
