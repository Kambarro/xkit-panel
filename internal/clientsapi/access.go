package clientsapi

// access.go — единый application-service выдачи и отзыва live-доступа клиента
// (этап 1.4, шаг D2). A-03/A-04: API и бот обязаны идти одним путём, иначе бот
// создаёт строку в БД без VLESS/Hysteria credentials, AWG-пира и assignment.

import (
	"context"
	"fmt"
	"strings"

	"github.com/kambarro/xkit-panel/internal/store"
)

func (a *API) syncHy2(ctx context.Context, ib *store.Inbound) (int, int, error) {
	if a.XraySyncHysteria2 == nil {
		return 0, 0, nil
	}
	return a.XraySyncHysteria2(ctx, ib)
}

func (a *API) ensureAWGPeer(email string) {
	if a.EnsureAWGPeer != nil {
		a.EnsureAWGPeer(email)
	}
}

func (a *API) removeAWGPeer(email string) error {
	if a.RemoveAWGPeer != nil {
		return a.RemoveAWGPeer(email)
	}
	return a.Store.DeleteAWGPeer(email)
}

func (a *API) ProvisionClientAccess(ctx context.Context, email string) error {
	return a.provision(ctx, email, nil)
}

// Separate a partial runtime change from a preflight error. After an attempted
// live write the caller must keep the database row available for revocation.
func (a *API) ProvisionWithReceipt(ctx context.Context, email string) (bool, error) {
	var applied bool
	err := a.provision(ctx, email, &applied)
	return applied, err
}

func (a *API) provision(ctx context.Context, email string, receipt *bool) error {
	cl, _ := a.Store.GetClient(email)
	if cl == nil {
		return fmt.Errorf("клиент %s не найден — provisioning невозможен", email)
	}
	// country_code из нод (как в manage.go): соло — без страны, каскад — нужна страна.
	// R-07: бот не спрашивает страну — при пустой стране выбираем доступную
	// по умолчанию (alive приоритетнее), а не отказываем в создании.
	// "any" = пользователь явно выбрал Any — balancer сам выбирает лучшую ноду,
	// НЕ перезаписываем на default country.
	var nodeCount int
	if err := a.Store.DB().QueryRow(`SELECT COUNT(*) FROM nodes WHERE enabled=1`).Scan(&nodeCount); err != nil {
		return err
	}
	if nodeCount > 0 && cl.Country == "" {
		country, err := a.defaultCascadeCountry()
		if err != nil {
			return fmt.Errorf("каскад включён (%d нод), но нет доступной страны для %s: %w", nodeCount, email, err)
		}
		code, _ := a.Store.LookupCountryCode(country)
		if _, err := a.Store.DB().Exec(
			`UPDATE clients SET country=?, country_code=?, updated_at=strftime('%s','now') WHERE email=?`,
			country, code, email); err != nil {
			return fmt.Errorf("клиент %s: не удалось сохранить страну по умолчанию %s: %w", email, country, err)
		}
		cl.Country, cl.CountryCode = country, code
		a.Store.AddEvent("client_country_default", "info",
			fmt.Sprintf("клиент %s: страна не задана — выбрана по умолчанию %s", email, country),
			fmt.Sprintf(`{"email":%q,"country":%q}`, email, country))
	}
	// AddUser во ВСЕ включённые inbound (горячо).
	applied := a.syncInboundUsersCtx(ctx, email, cl.UUID)
	// AWG: пир автоматически (если сервер включён).
	a.ensureAWGPeer(email)
	// Assign на лучшую ноду страны + push rules (только каскад).
	if a.ctrlC() != nil && nodeCount > 0 && cl.Country != "" {
		if _, err := a.ctrlC().PushAssignment(ctx, email, cl.Country); err != nil {
			applied = false
			a.Store.AddEvent("assign_error", "warn",
				fmt.Sprintf("клиент %s: назначение не удалось (доступ выдан): %v", email, err), "{}")
		}
	}
	if receipt != nil {
		*receipt = applied && ctx.Err() == nil && (nodeCount == 0 || a.ctrlC() != nil) && a.HasProfileLinks(cl.UUID, cl.Email, cl.Name, cl.SubID)
	}
	return nil
}

func (a *API) RevokeClientAccess(ctx context.Context, email string) error {
	// AUDIT-3a (Critical): при XrayAvailable()==false revoke пропускал весь цикл
	// и возвращал nil → DeleteClient удалял строку, права в Xray оставались.
	// Фикс: если есть включённые inbound, но gRPC недоступен — fail-closed.
	if !a.XrayAvailable() {
		ibs, _ := a.Store.AllInbounds()
		hasActive := false
		for _, ib := range ibs {
			if ib.Enabled && a.userProto(ib.Protocol) && ib.Tag != "api-in" && ib.Tag != "api" {
				hasActive = true
				break
			}
		}
		if hasActive {
			return fmt.Errorf("Xray недоступен, а входящие подключения активны — нельзя отозвать доступ")
		}
		// нет активных inbound — revoke не нужен, продолжаем (assignments + AWG)
	} else {
		var revokeErrs []string
		ibs, _ := a.Store.AllInbounds()
		for _, ib := range ibs {
			if !a.userProto(ib.Protocol) {
				continue
			}
			// hy2: пересоздание clients[] без удалённого (R-01: строка в БД ещё
			// enabled=1, поэтому исключаем email явно, иначе юзер вернётся).
			if ib.Protocol == "hysteria2" || ib.Protocol == "hysteria" {
				if ib.Enabled {
					if _, _, err := a.syncHy2Overrides(ctx, &ib, map[string]bool{email: false}); err != nil {
						revokeErrs = append(revokeErrs, fmt.Sprintf("hy2 %s: %v", ib.Tag, err))
					}
				}
				continue
			}
			if err := a.XrayRemoveUser(ctx, ib.Tag, email); err != nil {
				// не фатально: юзера могло не быть в этом inbound
				if !strings.Contains(err.Error(), "not found") && !strings.Contains(err.Error(), "already") {
					revokeErrs = append(revokeErrs, fmt.Sprintf("%s: %v", ib.Tag, err))
				}
			}
		}
		if len(revokeErrs) > 0 {
			// частичный провал: доступ мог остаться в части inbound — сообщаем.
			// Но assignments и AWG тоже нужно очистить (best-effort).
			_ = a.execQuery(`DELETE FROM assignments WHERE email=?`, email)
			if err := a.removeAWGPeer(email); err != nil {
				revokeErrs = append(revokeErrs, "AWG: "+err.Error())
			}
			return fmt.Errorf("не удалось полностью отозвать доступ: %s", strings.Join(revokeErrs, "; "))
		}
	}
	// assignments (syncAllRules — атомарно) — очищаем до SyncRulesNow.
	if err := a.execQuery(`DELETE FROM assignments WHERE email=?`, email); err != nil {
		return fmt.Errorf("не удалось отменить назначения клиента: %w", err)
	}
	// AWG-пир: убираем из сервера и БД (иначе пир остаётся осиротевшим)
	return a.removeAWGPeer(email)
}

func (a *API) defaultCascadeCountry() (string, error) {
	var country string
	err := a.Store.DB().QueryRow(
		`SELECT country FROM nodes
		 WHERE enabled=1 AND country<>''
		 ORDER BY CASE WHEN health='alive' THEN 0 ELSE 1 END, priority ASC, id ASC
		 LIMIT 1`).Scan(&country)
	if err != nil {
		return "", fmt.Errorf("нет включённых нод со страной: %w", err)
	}
	if country == "" {
		return "", fmt.Errorf("у включённых нод не заполнена страна")
	}
	return country, nil
}

func (a *API) syncInboundUsersCtx(ctx context.Context, email, uuid string) bool {
	if !a.XrayAvailable() {
		return false
	}
	ibs, err := a.Store.AllInbounds()
	if err != nil {
		return false
	}
	applied := true
	for _, ib := range ibs {
		if !ib.Enabled || !a.userProto(ib.Protocol) {
			continue
		}
		if ib.Tag == "api-in" || ib.Tag == "api" {
			continue
		}
		if ib.Protocol == "hysteria2" || ib.Protocol == "hysteria" {
			if _, _, err := a.syncHy2(ctx, &ib); err != nil {
				applied = false
				a.Store.AddEvent("client_sync", "warn", fmt.Sprintf("hy2 sync %s: %v", ib.Tag, err), "{}")
			}
			continue
		}
		if !a.Store.ProtocolAllowed(email, ib.Tag) {
			continue
		}
		flow := ""
		if (ib.Network == "tcp" || ib.Network == "") && (ib.Security == "reality" || ib.Security == "tls") {
			flow = "xtls-rprx-vision"
		}
		if err := a.XrayAddUserProto(ctx, ib.Tag, email, uuid, flow, ib.Protocol); err != nil {
			applied = false
			if strings.Contains(err.Error(), "already") {
				continue
			}
			a.Store.AddEvent("client_sync", "warn", fmt.Sprintf("AddUser %s в %s: %v", email, ib.Tag, err), "{}")
		}
	}
	return applied
}
