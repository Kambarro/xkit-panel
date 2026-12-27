// Package clientsapi — клиентские хендлеры панели (этап 1.4, шаг 2.4).
// Первая порция: HWID/IP-лимиты, автопродление, invite-ссылка/отвязка TG,
// публичный выбор страны. Зависимости — Store и accessor контроллера
// (PushAssignment при смене страны); xray/awg/подписочные сборки пока в api.
package clientsapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/bot"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/subscription"
)

// API — обработчики клиентского домена.
type API struct {
	Store *store.Store
	ctrl  func() *balancer.Controller
	// af — набор antifilter-правил для deeplink (живёт в routingapi; передаётся
	// функцией, чтобы не тянуть домен routing в clientsapi).
	af func(hasNodes bool) *subscription.AntifilterRules

	QuotaBaseline       func(context.Context, string) (int64, int64, bool)
	RevokeAccess        func(ctx context.Context, email string) error
	SyncHy2Overrides    func(ctx context.Context, ib *store.Inbound, override map[string]bool) (int, int, error)
	XrayAvailable       func() bool
	XrayAddUserProto    func(ctx context.Context, tag, email, uuid, flow, proto string) error
	XrayRemoveUser      func(ctx context.Context, tag, email string) error
	UserProto           func(proto string) bool
	AddRollback         func(kind, sev, msg, entity, id, action string, before map[string]any)
	Exec                func(query string, args ...any) error
	XraySyncHysteria2   func(ctx context.Context, ib *store.Inbound) (int, int, error)
	EnsureAWGPeer       func(email string)
	RemoveAWGPeer       func(email string) error
	RevokeAWGFlows      func(email string)
	Domain              func() string
	MasterParams        func() subscription.MasterParams
	EnsureAWGPeerForSub func(email string)
	AWGPeerLink         func(subID string) string
	TGProxyLinks        func() []string
	FailoverFn          func(ctx context.Context, nodeID string, loads map[string]balancer.NodeLoad) (int, error)
	NewUUID             func() string
	GetNode             func(id string) *store.Node
}

// NewDeps — конструктор с зависимостями.
func NewDeps(d Deps) *API {
	return &API{Store: d.Store, ctrl: d.Ctrl, af: d.AF, QuotaBaseline: d.QuotaBaseline,
		SyncHy2Overrides: d.SyncHy2Overrides, XrayAvailable: d.XrayAvailable,
		XrayAddUserProto: d.XrayAddUserProto, XrayRemoveUser: d.XrayRemoveUser,
		UserProto: d.UserProto, AddRollback: d.AddRollback, Exec: d.Exec,
		XraySyncHysteria2: d.XraySyncHysteria2, EnsureAWGPeer: d.EnsureAWGPeer, RemoveAWGPeer: d.RemoveAWGPeer, RevokeAWGFlows: d.RevokeAWGFlows,
		Domain: d.Domain, MasterParams: d.MasterParams, EnsureAWGPeerForSub: d.EnsureAWGPeerForSub,
		AWGPeerLink: d.AWGPeerLink, TGProxyLinks: d.TGProxyLinks,
		FailoverFn: d.FailoverFn, NewUUID: d.NewUUID, GetNode: d.GetNode}
}

// Deps — зависимости домена.
type Deps struct {
	Store *store.Store
	Ctrl  func() *balancer.Controller
	AF    func(hasNodes bool) *subscription.AntifilterRules

	QuotaBaseline    func(context.Context, string) (int64, int64, bool)
	SyncHy2Overrides func(ctx context.Context, ib *store.Inbound, override map[string]bool) (int, int, error)
	XrayAvailable    func() bool
	XrayAddUserProto func(ctx context.Context, tag, email, uuid, flow, proto string) error
	XrayRemoveUser   func(ctx context.Context, tag, email string) error
	UserProto        func(proto string) bool
	AddRollback      func(kind, sev, msg, entity, id, action string, before map[string]any)
	Exec             func(query string, args ...any) error

	XraySyncHysteria2   func(ctx context.Context, ib *store.Inbound) (int, int, error)
	EnsureAWGPeer       func(email string)
	RemoveAWGPeer       func(email string) error
	RevokeAWGFlows      func(email string)
	Domain              func() string
	MasterParams        func() subscription.MasterParams
	EnsureAWGPeerForSub func(email string)
	AWGPeerLink         func(subID string) string
	TGProxyLinks        func() []string
	FailoverFn          func(ctx context.Context, nodeID string, loads map[string]balancer.NodeLoad) (int, error)
	NewUUID             func() string
	GetNode             func(id string) *store.Node
}

func (a *API) afRules(hasNodes bool) *subscription.AntifilterRules {
	if a.af == nil {
		return nil
	}
	return a.af(hasNodes)
}

func (a *API) ctrlC() *balancer.Controller {
	if a.ctrl == nil {
		return nil
	}
	return a.ctrl()
}

func (a *API) SetHWIDLimit(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
		Limit int    `json:"limit"` // 0 = без лимита
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		http.Error(w, "email required", 400)
		return
	}
	if body.Limit < 0 {
		body.Limit = 0
	}
	if err := a.Store.SetClientHWIDLimit(body.Email, body.Limit); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.AddEvent("client_hwid", "ok", "лимит устройств "+body.Email, "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "email": body.Email, "hwid_limit": body.Limit})
}

func (a *API) ClientDevices(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	if email == "" {
		http.Error(w, "email required", 400)
		return
	}
	devs, err := a.Store.Devices(email)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	if devs == nil {
		devs = []store.Device{}
	}
	httpx.WriteJSON(w, map[string]any{"devices": devs, "limit": a.Store.ClientHWIDLimit(email), "count": len(devs)})
}

func (a *API) RemoveDevice(w http.ResponseWriter, r *http.Request) {
	var body struct{ Email, HWID string }
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" || body.HWID == "" {
		http.Error(w, "email and hwid required", 400)
		return
	}
	if err := a.Store.RemoveDevice(body.Email, body.HWID); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.AddEvent("client_hwid", "ok", "устройство отвязано "+body.Email, "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true})
}

func (a *API) SetIPLimit(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
		Limit *int   `json:"limit"`
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	if err != nil || json.Unmarshal(data, &body) != nil || body.Email == "" || body.Limit == nil || *body.Limit < 0 {
		http.Error(w, "Нужны email и целый limit ≥ 0 (0 — снять лимит IP)", http.StatusBadRequest)
		return
	}
	saved, err := a.Store.SetClientIPLimitWithReceipt(r.Context(), body.Email, *body.Limit)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrIPControlDisabled):
			http.Error(w, err.Error(), http.StatusConflict)
		case errors.Is(err, sql.ErrNoRows):
			http.Error(w, "Клиент не найден", http.StatusNotFound)
		default:
			http.Error(w, "Не удалось сохранить лимит IP", http.StatusInternalServerError)
		}
		return
	}
	a.Store.AddEvent("client_ip", "ok", "лимит IP "+body.Email, "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "email": body.Email, "ip_limit": saved})
}

func (a *API) SetAutoRenew(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email        string `json:"email"`
		Mode         string `json:"mode"`
		Days         int    `json:"days"`
		ResetTraffic bool   `json:"reset_traffic"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		http.Error(w, "email required", 400)
		return
	}
	valid := map[string]bool{"none": true, "daily": true, "weekly": true, "monthly": true, "days": true}
	if !valid[body.Mode] {
		http.Error(w, "mode: none/daily/weekly/monthly/days", 400)
		return
	}
	saved, err := a.Store.SetAutoRenewWithReceipt(body.Email, body.Mode, body.Days, body.ResetTraffic)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.AddEvent("autorenew_config", "ok", "автопродление "+body.Email+": "+body.Mode, "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "email": body.Email, "mode": saved.Mode, "days": saved.Days, "reset_traffic": saved.ResetTraffic})
}

func (a *API) GetAutoRenew(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	if email == "" {
		http.Error(w, "email required", 400)
		return
	}
	ar := a.Store.GetAutoRenew(email)
	var expiry int64
	a.Store.DB().QueryRow(`SELECT expiry FROM clients WHERE email=?`, email).Scan(&expiry)
	base := ar.LastRenewAt
	if base == 0 {
		base = expiry
	}
	if base == 0 {
		base = time.Now().Unix()
	}
	next := store.NextRenewTime(ar.Mode, ar.Days, base)
	httpx.WriteJSON(w, map[string]any{"mode": ar.Mode, "days": ar.Days, "reset_traffic": ar.ResetTraffic, "last_renew_at": ar.LastRenewAt, "next_renew": next, "expiry": expiry})
}

func (a *API) ClaimLink(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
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
	// имя бота для ссылки (из settings или env)
	botUsername := a.Store.GetSetting("tg_bot_username", "")
	token := bot.GenerateClaimToken()
	if err := a.Store.IssueTelegramClaim(body.Email, token); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "Клиент уже привязан или недоступен", 409)
			return
		}
		http.Error(w, "Не удалось создать приглашение", 500)
		return
	}
	link := ""
	if botUsername != "" {
		link = fmt.Sprintf("https://t.me/%s?start=%s", botUsername, token)
	}
	w.Header().Set("Cache-Control", "no-store")
	a.Store.AddEvent("tg_claim", "ok", "создана ссылка-приглашение для "+body.Email, "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "email": body.Email, "token": token, "link": link, "bot_username": botUsername})
}

func (a *API) UnlinkTG(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		http.Error(w, "email required", 400)
		return
	}
	if _, err := a.Store.DB().Exec(`UPDATE clients SET tg_chat_id=0, tg_claim_token='', updated_at=strftime('%s','now') WHERE email=?`, body.Email); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.AddEvent("tg_claim", "ok", "Telegram отвязан от "+body.Email, "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true})
}

func (a *API) PublicClientCountry(w http.ResponseWriter, r *http.Request, subID string) {
	var email, country string
	var code uint32
	err := a.Store.DB().QueryRow(`SELECT email,country,country_code FROM clients WHERE sub_id=? AND enabled=1`, subID).Scan(&email, &country, &code)
	if err != nil {
		http.Error(w, "not found", 404)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet {
		// доступные страны из живых включённых нод; код — КАНОН country_codes
		// (УРОК QA BUG-1/7: nodes.country_code рассинхронизирован — US=1=NL).
		type cEntry struct {
			Country string `json:"country"`
			Code    uint32 `json:"code"`
		}
		var avail []cEntry
		rows, err := a.Store.DB().Query(`SELECT DISTINCT n.country, COALESCE(cc.code, n.country_code) FROM nodes n LEFT JOIN country_codes cc ON cc.country=n.country WHERE n.enabled=1 AND COALESCE(cc.code, n.country_code)>0 ORDER BY n.country`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var c cEntry
				rows.Scan(&c.Country, &c.Code)
				avail = append(avail, c)
			}
		}
		cur := country
		if cur == "" {
			cur = "any"
		}
		// текущий код клиента тоже из канона (в БД мог залипнуть старый)
		if cur != "any" {
			if cc, _ := a.Store.LookupCountryCode(cur); cc > 0 {
				code = cc
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"country": cur, "code": code, "available": avail})
		return
	}
	if r.Method == http.MethodPost {
		var body struct {
			Country string `json:"country"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		// единая точка: нормализация/валидация/rate-limit(10с)/запись/аудит
		newCountry := strings.TrimSpace(body.Country)
		if newCountry == "" || strings.EqualFold(newCountry, "any") {
			newCountry = "any"
		}
		previous := store.Client{Email: email, SubID: subID, Country: country, CountryCode: code}
		change, err := a.Store.ChangeSubscriptionCountry(r.Context(), previous, newCountry, 0)
		if errors.Is(err, store.ErrCountryRateLimit) {
			http.Error(w, err.Error(), http.StatusTooManyRequests)
			return
		}
		if errors.Is(err, store.ErrCountryUnavailable) {
			http.Error(w, err.Error(), 400)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		defer change.Done()
		newCode := change.Code
		// A-28: при провале PushAssignment откатываем страну к прежней и
		// возвращаем ok:false/degraded. Прежде country уже была записана и
		// event создан до PushAssignment; при ошибке назначения handler лишь
		// добавлял warning и возвращал ok:true — страница показывала новую
		// страну, трафик шёл через прежнюю.
		if a.ctrlC() != nil {
			if _, err := a.ctrlC().PushAssignment(r.Context(), email, newCountry); err != nil {
				a.Store.AddEvent("country_change", "error",
					fmt.Sprintf("%s → %s: назначение провалено, откат страны: %v", email, newCountry, err),
					fmt.Sprintf(`{"email":%q}`, email))
				// откат к прежней стране (snapshot из SELECT выше) без проверки
				// доступности: R-12 — страна могла уже исчезнуть с мастера,
				// но вернуть клиента на неё всё равно обязаны.
				prev := country
				prevCode := code
				if prev == "" {
					prev = "any"
					prevCode = 0
				}
				if rerr := change.Rollback(); rerr != nil {
					a.Store.AddEvent("country_change", "error",
						fmt.Sprintf("%s: откат страны на %s не выполнен: %v", email, prev, rerr),
						fmt.Sprintf(`{"email":%q}`, email))
					// не врём про состояние: отдаём фактическую страну из БД
					actual := newCountry
					actualCode := newCode
					if cl, _ := a.Store.GetClient(email); cl != nil {
						if cl.Country != "" {
							actual = cl.Country
						}
						actualCode = cl.CountryCode
					}
					httpx.WriteJSON(w, map[string]any{"ok": false, "degraded": true,
						"country": actual, "code": actualCode,
						"error": "не удалось переключить маршрут и не удалось откатить страну: " + rerr.Error()})
					return
				}
				httpx.WriteJSON(w, map[string]any{"ok": false, "degraded": true,
					"country": prev, "code": prevCode,
					"error": "не удалось переключить маршрут на новую страну — страна откатана, повторите позже"})
				return
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"ok": true, "country": newCountry, "code": newCode})
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}
