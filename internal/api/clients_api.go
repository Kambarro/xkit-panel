package api

// clients_api.go — точка сборки клиентского домена (этап 1.4, шаг 2.4).
// Логика домена живёт в internal/clientsapi; здесь accessor'ы на изменяемые
// поля Server (контроллер балансировщика, antifilter-правила для deeplink).

import (
	"context"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/clientsapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/subscription"
)

func (s *Server) clientsAPI() *clientsapi.API {
	return clientsapi.NewDeps(clientsapi.Deps{
		Store: s.store, QuotaBaseline: s.xray.QuotaBaseline,
		Ctrl: func() *balancer.Controller { return s.ctrl },
		// activeRules живёт в routingapi; отдаём через его же точку сборки,
		// чтобы не дублировать логику antifilter.
		AF: func(hasNodes bool) *subscription.AntifilterRules {
			return s.routingAPI().AntifilterSubscriptionRules(hasNodes)
		},
		SyncHy2Overrides: s.syncHysteria2AccessOverrides,
		XrayAvailable:    func() bool { return s.xray != nil },
		XrayAddUserProto: func(ctx context.Context, tag, email, uuid, flow, proto string) error {
			if s.xray == nil {
				return errNoXray
			}
			return s.xray.AddUserProto(ctx, tag, email, uuid, flow, proto)
		},
		XrayRemoveUser: func(ctx context.Context, tag, email string) error {
			if s.xray == nil {
				return errNoXray
			}
			return s.xray.RemoveUser(ctx, tag, email)
		},
		UserProto: userProto,
		AddRollback: func(kind, sev, msg, entity, id, action string, before map[string]any) {
			s.AddEventWithRollback(kind, sev, msg, RollbackSnapshot{Entity: entity, ID: id, Action: action, Before: before})
		},
		Exec: s.execLogged,
		XraySyncHysteria2: func(ctx context.Context, ib *store.Inbound) (int, int, error) {
			return s.syncHysteria2Access(ctx, ib)
		},
		Domain:              func() string { return s.domain },
		MasterParams:        func() subscription.MasterParams { return s.master },
		EnsureAWGPeerForSub: s.EnsureAWGPeerForSub,
		AWGPeerLink: func(subID string) string {
			if peer, ok := s.AWGPeerBySubID(subID); ok {
				return peer.VPNLink()
			}
			return ""
		},
		TGProxyLinks: s.tgProxyLinksOrEmpty,
		FailoverFn: func(ctx context.Context, nodeID string, loads map[string]balancer.NodeLoad) (int, error) {
			if s.ctrl != nil {
				return s.ctrl.FailoverNode(ctx, nodeID, loads)
			}
			return s.bal.FailoverNode(ctx, nodeID, loads)
		},
		NewUUID:        newUUID,
		GetNode:        s.getNode,
		EnsureAWGPeer:  s.ensureAWGPeer,
		RemoveAWGPeer:  s.removeAWGPeer,
		RevokeAWGFlows: s.revokeAWGFlows,
	})
}

// tgProxyLinksOrEmpty — TG-прокси ссылки, если менеджер поднят.
func (s *Server) tgProxyLinksOrEmpty() []string {
	if s.tgMgr == nil {
		return nil
	}
	return s.TGProxyLinks()
}
