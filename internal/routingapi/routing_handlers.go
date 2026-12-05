package routingapi

// routing_handlers.go — режим маршрутизации, antifilter-наборы и публичные
// хендлеры роутинга (этап 1.4, шаг 2.3). Тела перенесены из internal/api без
// изменения логики; api держит тонкие обёртки.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/subscription"
)

// RoutingMode — GET/POST /api/routing/mode.
// GET → {mode, effective, has_nodes, margin, always, conflicts, categories, antifilter}
// POST {mode?, margin?, always?, dns?} — переключение/правила владельца.
func (a *API) RoutingMode(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var body store.RoutingSettingsPatch
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		norm, err := body.Normalized()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		body = norm
		if body.Mode != nil && *body.Mode == "antifilter" {
			var n int
			if err := a.Store.DB().QueryRowContext(r.Context(), `SELECT COUNT(*) FROM nodes WHERE enabled=1`).Scan(&n); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if n == 0 {
				http.Error(w, "antifilter недоступен без нод (соло-режим)", http.StatusBadRequest)
				return
			}
			af := a.afMgr()
			if af == nil || !af.Ready() {
				http.Error(w, "blocked-список ещё не загружен — нажмите «Обновить» и повторите (пустой кеш: режим не включается молча)", http.StatusConflict)
				return
			}
		}
		// Все присланные поля коммитятся одной транзакцией; событий и живых
		// эффектов до этого момента нет (R-11).
		marginChanged, err := a.Store.ApplyRoutingSettings(r.Context(), body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if body.Mode != nil {
			a.Store.AddEvent("routing", "ok", "режим маршрутизации: "+modeLabel(*body.Mode), "{}")
		}
		if body.Margin != nil {
			a.Store.AddEvent("routing", "ok", "antifilter /24-margin: "+boolOnOff(*body.Margin), "{}")
			if marginChanged {
				if af := a.afMgr(); af != nil {
					ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
					if _, err := af.RefreshNow(ctx); err != nil {
						log.Printf("antifilter: refresh после смены margin: %v", err)
					}
					cancel()
				}
			}
		}
		if body.Always != nil {
			a.Store.AddEvent("routing", "ok", "always-правила обновлены", "{}")
		}
		if body.DNS != nil {
			a.Store.AddEvent("routing", "ok", "DNS подписок обновлён", "{}")
		}
		// горячая пересборка правил мастера; подписки станут mode-aware при запросе.
		// A-27: единый SyncRulesNow в конце — все поля применены консистентно.
		if ctrl := a.ctrlC(); ctrl != nil {
			ctrl.SyncRulesNow(r.Context())
		}
	}
	var n int
	a.Store.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE enabled=1`).Scan(&n)
	mode := a.Store.RoutingMode()
	afState := a.Store.AntifilterState()
	af := a.afMgr()
	resp := map[string]any{
		"mode":       mode,
		"effective":  a.Store.EffectiveRoutingMode(n > 0),
		"has_nodes":  n > 0,
		"margin":     a.Store.AntifilterMargin(),
		"always":     a.Store.AlwaysRules(),
		"conflicts":  routing.AlwaysConflicts(a.Store.AlwaysRules()),
		"categories": routing.AlwaysCategories(),
		"antifilter": afState,
		"dns":        a.Store.DNSSettings(),
		"ready":      af != nil && af.Ready(),
	}
	if r.Method == http.MethodPost {
		resp["ok"] = true
	}
	httpx.WriteJSON(w, resp)
}

func modeLabel(m string) string {
	switch m {
	case "solo":
		return "соло (всё напрямую)"
	case "ru-direct":
		return "РФ напрямую, остальное через ноды"
	case "antifilter":
		return "antifilter (заблокированное через ноды)"
	}
	return "авто"
}

func boolOnOff(b bool) string {
	if b {
		return "вкл"
	}
	return "выкл"
}

// AntifilterRefresh — POST /api/routing/antifilter/refresh (кнопка UI).
func (a *API) AntifilterRefresh(w http.ResponseWriter, r *http.Request) {
	af := a.afMgr()
	if af == nil {
		http.Error(w, "antifilter manager не инициализирован", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	st, err := af.RefreshNow(ctx)
	if err != nil {
		httpx.WriteJSON(w, map[string]any{"ok": false, "error": err.Error(), "state": st})
		return
	}
	if ctrl := a.ctrlC(); ctrl != nil {
		ctrl.SyncRulesNow(ctx)
	}
	httpx.WriteJSON(w, map[string]any{"ok": true, "state": st})
}

// ClientCryptoLink — GET /api/clients/crypto-link?email=... → {link, available}.
// Зашифрованная ссылка подписки для Happ: адрес подписки не раскрывается.
func (a *API) ClientCryptoLink(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	cl, err := a.Store.GetClient(email)
	if err != nil || cl == nil {
		http.Error(w, "client not found", 404)
		return
	}
	if !subscription.HappCryptoAvailable() {
		httpx.WriteJSON(w, map[string]any{"available": false, "link": ""})
		return
	}
	subURL := fmt.Sprintf("https://%s/%s/%s", a.domainName(), a.Store.SubPrefix(), cl.SubID)
	link, err := subscription.HappCryptoLink(subURL)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	httpx.WriteJSON(w, map[string]any{"available": true, "link": link, "sub_url": subURL})
}

// PublicClientRouting — публичный API роутинга клиента по subId (без auth).
// GET /<prefix>/<subId>/routing → {mode, rules, allowed, default}
// POST {mode, rules} — клиент меняет свои правила (если allowed владельцем).
func (a *API) PublicClientRouting(w http.ResponseWriter, r *http.Request, subID string) {
	var email string
	err := a.Store.DB().QueryRow(`SELECT email FROM clients WHERE sub_id=? AND enabled=1`, subID).Scan(&email)
	if err != nil {
		http.Error(w, "not found", 404)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet {
		mode, rules, allowed := a.Store.ClientRouting(email)
		json.NewEncoder(w).Encode(map[string]any{
			"mode": mode, "rules": rules, "allowed": allowed,
			"default": a.Store.DefaultRouting(),
		})
		return
	}
	if r.Method == http.MethodPost {
		var body struct {
			Mode  string              `json:"mode"`
			Rules routing.CustomRules `json:"rules"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		_, _, allowed := a.Store.ClientRouting(email)
		if body.Mode == "custom" && !allowed {
			http.Error(w, "кастомный роутинг запрещён владельцем", http.StatusForbidden)
			return
		}
		if body.Mode != "custom" {
			body.Mode = "default"
		}
		sr := store.CustomRules{DirectSites: body.Rules.DirectSites, ProxySites: body.Rules.ProxySites,
			BlockSites: body.Rules.BlockSites, DirectIP: body.Rules.DirectIP,
			ProxyIP: body.Rules.ProxyIP, BlockIP: body.Rules.BlockIP}
		if err := a.Store.SetClientRouting(email, body.Mode, sr); err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		a.Store.AddEvent("routing", "ok", "клиент "+email+" изменил свои правила ("+body.Mode+")", "{}")
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "mode": body.Mode})
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

// ServeAntifilterBlocked — blocked-наборы для клиентских подписок (без auth,
// случайный subId как у подписки).
func (a *API) ServeAntifilterBlocked(w http.ResponseWriter, r *http.Request, subID, kind string) {
	var email string
	err := a.Store.DB().QueryRow(`SELECT email FROM clients WHERE sub_id=? AND enabled=1`, subID).Scan(&email)
	af := a.afMgr()
	if err != nil || af == nil {
		http.NotFound(w, r) // анти-пробинг: мусор → 404 как decoy
		return
	}
	af.ServeBlocked(w, r, kind)
}

// AntifilterSubscriptionRules — mode-aware набор для генераторов подписок.
// Без непустого blocked-доменного списка возвращает nil: подписка остаётся дефолтной.
func (a *API) AntifilterSubscriptionRules(hasNodes bool) *subscription.AntifilterRules {
	af := a.afMgr()
	if a.Store.EffectiveRoutingMode(hasNodes) != "antifilter" || af == nil || !af.Ready() {
		return nil
	}
	ds, err := af.BlockedDomains()
	if err != nil || len(ds) == 0 {
		return nil
	}
	ar := subscription.AntifilterFromAlways(a.Store.AlwaysRules())
	ar.BlockedDomains = ds
	return &ar
}