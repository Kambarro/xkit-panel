package clientsapi

// protocols.go — per-client набор протоколов (этап 1.4, шаг D3): свой набор >
// группа > все включённые. Реальный запрет = убрать из inbound, а не спрятать
// ссылку. Логика перенесена из internal/api без изменения поведения.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/subscription"
)

func (a *API) GetClientProtocols(w http.ResponseWriter, r *http.Request) {
	email := r.URL.Query().Get("email")
	if email == "" {
		http.Error(w, "email обязателен", 400)
		return
	}
	eff, source := a.Store.EffectiveProtocols(email)
	override := a.Store.ClientProtocols(email)
	// все включённые протоколы (для UI выбора)
	type proto struct {
		Tag      string `json:"tag"`
		Protocol string `json:"protocol"`
		Network  string `json:"network"`
		Security string `json:"security"`
		Port     int    `json:"port"`
		AutoAdd  bool   `json:"auto_add"`
	}
	var all []proto
	ibs, _ := a.Store.AllInbounds()
	for _, ib := range ibs {
		if !ib.Enabled || ib.Tag == "api-in" || ib.Tag == "api" {
			continue
		}
		all = append(all, proto{ib.Tag, ib.Protocol, ib.Network, ib.Security, ib.Port, a.Store.InboundAutoAdd(ib.Tag)})
	}
	var squadID string
	a.Store.DB().QueryRow(`SELECT squad_id FROM clients WHERE email=?`, email).Scan(&squadID)
	httpx.WriteJSON(w, map[string]any{
		"email": email, "effective": eff, "source": source,
		"override": override, "squad_id": squadID, "available": all,
	})
}

func (a *API) SetClientProtocols(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Email     string   `json:"email"`
		Protocols []string `json:"protocols"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Email == "" {
		http.Error(w, "email обязателен", 400)
		return
	}
	unlock, err := a.Store.LockClientAccess(r.Context(), body.Email)
	if err != nil {
		http.Error(w, "client unavailable", 503)
		return
	}
	defer unlock()
	cl, _ := a.Store.GetClient(body.Email)
	if cl == nil {
		http.Error(w, "клиент не найден", 404)
		return
	}
	// AUDIT-3b (Critical): SetClientProtocols сначала писал в БД, потом sync;
	// при ошибке revoke возвращал 200, протокол в БД уже заменён → права в Xray
	// не соответствуют БД. Фикс: сохранить старое, записать новое, sync, при ошибке — откатить.
	oldProtocols := a.Store.ClientProtocols(body.Email)
	if err := a.Store.SetClientProtocols(body.Email, body.Protocols); err != nil {
		http.Error(w, "не удалось сохранить настройки протоколов клиента: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if err := a.SyncClientInboundAccess(r, body.Email, cl.UUID); err != nil {
		// БД сначала возвращаем в исходное состояние, затем best-effort
		// восстанавливаем соответствующий набор пользователей в Xray.
		rollbackErr := a.Store.SetClientProtocols(body.Email, oldProtocols)
		if rollbackErr == nil {
			rollbackErr = a.SyncClientInboundAccess(r, body.Email, cl.UUID)
		}
		msg := "не удалось применить настройки протоколов клиента: " + err.Error()
		if rollbackErr != nil {
			msg += "; откат выполнен не полностью: " + rollbackErr.Error()
		}
		status := http.StatusBadGateway
		if a.XrayAvailable == nil || !a.XrayAvailable() {
			status = http.StatusServiceUnavailable
		}
		http.Error(w, msg, status)
		return
	}
	src := "наследует"
	if body.Protocols != nil {
		src = fmt.Sprintf("свой набор (%d)", len(body.Protocols))
	}
	a.Store.AddEvent("client_protocols", "ok", fmt.Sprintf("%s: протоколы — %s", body.Email, src), "{}")
	eff, source := a.Store.EffectiveProtocols(body.Email)
	httpx.WriteJSON(w, map[string]any{"ok": true, "email": body.Email, "effective": eff, "source": source})
}

func (a *API) SyncClientInboundAccess(r *http.Request, email, uuid string) error {
	// Editing a paused subscription changes its future preferences, not live access.
	cl, err := a.Store.GetClient(email)
	if err != nil || cl == nil || cl.UUID != uuid {
		return fmt.Errorf("клиент недоступен или изменился")
	}
	if !cl.Enabled {
		return nil
	}
	if a.XrayAvailable == nil || !a.XrayAvailable() {
		ibs, err := a.Store.AllInbounds()
		if err != nil {
			return fmt.Errorf("загрузка входящих подключений: %w", err)
		}
		for _, ib := range ibs {
			if ib.Enabled && a.userProto(ib.Protocol) && ib.Tag != "api-in" && ib.Tag != "api" {
				return fmt.Errorf("Xray недоступен, входящее подключение %s активно", ib.Tag)
			}
		}
		return nil
	}
	ibs, err := a.Store.AllInbounds()
	if err != nil {
		return fmt.Errorf("загрузка входящих подключений: %w", err)
	}
	for _, ib := range ibs {
		if !ib.Enabled || !a.userProto(ib.Protocol) || ib.Tag == "api-in" || ib.Tag == "api" {
			continue
		}
		if ib.Protocol == "hysteria2" || ib.Protocol == "hysteria" {
			if _, _, err := a.syncHy2(r.Context(), &ib); err != nil {
				a.Store.AddEvent("client_sync", "warn", fmt.Sprintf("синхронизация Hysteria2 %s: %v", ib.Tag, err), "{}")
				return fmt.Errorf("синхронизация Hysteria2 %s: %w", ib.Tag, err)
			}
			continue
		}
		if a.Store.ProtocolAllowed(email, ib.Tag) {
			flow := ""
			if (ib.Network == "tcp" || ib.Network == "") && (ib.Security == "reality" || ib.Security == "tls") {
				flow = "xtls-rprx-vision"
			}
			if a.XrayAddUserProto == nil {
				return fmt.Errorf("Xray не может добавить пользователя в подключение %s", ib.Tag)
			}
			if err := a.XrayAddUserProto(r.Context(), ib.Tag, email, uuid, flow, ib.Protocol); err != nil && !strings.Contains(err.Error(), "already") {
				a.Store.AddEvent("client_sync", "warn", fmt.Sprintf("добавление пользователя %s в %s: %v", email, ib.Tag, err), "{}")
				return fmt.Errorf("добавление пользователя в %s: %w", ib.Tag, err)
			}
		} else {
			// Реальный запрет: ошибка удаления не должна превращаться в HTTP 200.
			if a.XrayRemoveUser == nil {
				return fmt.Errorf("Xray не может удалить пользователя из подключения %s", ib.Tag)
			}
			if err := a.XrayRemoveUser(r.Context(), ib.Tag, email); err != nil &&
				!strings.Contains(err.Error(), "not found") && !strings.Contains(err.Error(), "already") {
				a.Store.AddEvent("client_sync", "warn", fmt.Sprintf("удаление пользователя %s из %s: %v", email, ib.Tag, err), "{}")
				return fmt.Errorf("удаление пользователя из %s: %w", ib.Tag, err)
			}
		}
	}
	return nil
}

// SubscriptionLinks — единственная сборка ссылок для публичной подписки: spec'ы
// включённых in_sub inbound (скрытые — как домен:443 TLS через dispatcher),
// фильтр по эффективному набору клиента, AWG-ссылка и TG-прокси.
// SubscriptionLinks — единственная сборка ссылок для публичной подписки и админ-превью.
func (a *API) SubscriptionLinks(uuid, email, name, subID string) []string {
	return a.subscriptionLinks(uuid, email, name, subID, false)
}

// Checking a Telegram action must not create peers. A proxy or a legacy
// fallback URL does not confirm that a VPN profile was provisioned.
func (a *API) HasProfileLinks(uuid, email, name, subID string) bool {
	return len(a.subscriptionLinks(uuid, email, name, subID, true)) > 0
}

func (a *API) subscriptionLinks(uuid, email, name, subID string, checkOnly bool) []string {
	var specs []subscription.InboundSpec
	rows, _ := a.Store.DB().Query(`SELECT tag,protocol,port,network,security,settings,stream,hidden,public_port FROM inbounds WHERE enabled=1 AND in_sub=1 AND tag NOT IN ('api-in','api','tls-dispatcher')`)
	if rows != nil {
		for rows.Next() {
			var tag, protocol, network, security, settingsJ, streamJ string
			var port, hidden, pubPort int
			rows.Scan(&tag, &protocol, &port, &network, &security, &settingsJ, &streamJ, &hidden, &pubPort)
			sp := subscription.ParseInboundSpec(tag, protocol, port, network, security, settingsJ, streamJ)
			// Скрытый inbound публикуется как домен:443 TLS через dispatcher.
			if hidden == 1 && pubPort > 0 {
				sp.Port = pubPort
				sp.Security = "tls"
				sni := a.domain()
				if sn, _ := sp.Settings["subSni"].(string); sn != "" {
					sni = sn
				}
				sp.Stream["tlsSettings"] = map[string]any{"serverName": sni}
			}
			specs = append(specs, sp)
		}
		rows.Close()
	}

	// Свой набор клиента важнее группы; nil означает все включённые протоколы.
	if effective, _ := a.Store.EffectiveProtocols(email); effective != nil {
		allowed := map[string]bool{}
		for _, tag := range effective {
			allowed[tag] = true
		}
		var filtered []subscription.InboundSpec
		for _, sp := range specs {
			if allowed[sp.Tag] {
				filtered = append(filtered, sp)
			}
		}
		specs = filtered
	}

	var links []string
	if len(specs) > 0 {
		var hosts []subscription.HostEntry
		if masterHosts, _ := a.Store.AllMasterHosts(); len(masterHosts) > 0 {
			for _, h := range masterHosts {
				hosts = append(hosts, subscription.HostEntry{Address: h.Address, Port: h.Port, SNI: h.SNI, Label: h.Label})
			}
		}
		links = subscription.LinksFromInboundsHosts(specs, uuid, email, name, hosts, a.domain())
	} else if !checkOnly && a.needsLegacyProfile() {
		// Только установки без строк inbounds: скрытый REALITY не возвращаем через fallback.
		master := a.masterParams()
		master.Address, master.Port, master.SNI = a.domain(), 443, a.domain()
		links = subscription.ClientLinks(uuid, email, name, master)
	}

	if !checkOnly {
		a.ensureAWGPeerForSub(email)
	}
	if link := a.awgPeerLink(subID); link != "" {
		links = append(links, link)
	}
	if !checkOnly {
		links = append(links, a.tgProxyLinks()...)
	}
	return links
}

func (a *API) needsLegacyProfile() bool {
	var empty bool
	err := a.Store.DB().QueryRow(`SELECT NOT EXISTS(SELECT 1 FROM inbounds WHERE tag NOT IN ('api-in','api','tls-dispatcher'))`).Scan(&empty)
	return err == nil && empty
}

func (a *API) domain() string {
	if a.Domain == nil {
		return ""
	}
	return a.Domain()
}

func (a *API) masterParams() subscription.MasterParams {
	if a.MasterParams == nil {
		return subscription.MasterParams{}
	}
	return a.MasterParams()
}

func (a *API) ensureAWGPeerForSub(email string) {
	if a.EnsureAWGPeerForSub != nil {
		a.EnsureAWGPeerForSub(email)
	}
}

func (a *API) awgPeerLink(subID string) string {
	if a.AWGPeerLink == nil {
		return ""
	}
	return a.AWGPeerLink(subID)
}

func (a *API) tgProxyLinks() []string {
	if a.TGProxyLinks == nil {
		return nil
	}
	return a.TGProxyLinks()
}
