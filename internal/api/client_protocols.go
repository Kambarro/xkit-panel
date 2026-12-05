package api

// client_protocols.go — HTTP-слой per-client набора протоколов и сборки ссылок
// подписки. Логика — в internal/clientsapi/protocols.go (этап 1.4, шаг D3).

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/subscription"
)

// userProto — протоколы с per-user account (gRPC AddUser/RemoveUser).
func userProto(p string) bool {
	return p == "vless" || p == "trojan" || p == "vmess" || p == "hysteria2"
}

func (s *Server) getClientProtocols(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().GetClientProtocols(w, r)
}

func (s *Server) setClientProtocols(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().SetClientProtocols(w, r)
}

func (s *Server) syncClientInboundAccess(r *http.Request, email, uuid string) error {
	return s.clientsAPI().SyncClientInboundAccess(r, email, uuid)
}

// SubscriptionLinks — единственная точка сборки ссылок подписки.
func (s *Server) SubscriptionLinks(uuid, email, name, subID string) []string {
	return s.clientsAPI().SubscriptionLinks(uuid, email, name, subID)
}

var _ = subscription.InboundSpec{}
