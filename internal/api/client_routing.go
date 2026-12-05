package api

// client_routing.go — HTTP-слой per-client роутинга. Логика — в
// internal/clientsapi/routing.go (шаг 2.4b); таблица маршрутов не менялась.
//
// GET  /api/clients/routing?email → {mode, rules, allowed, default, merged, deeplink}
// POST /api/clients/routing {email, mode, rules}
// POST /api/clients/routing/allow {email, allow}
// GET  /api/clients/routing/deeplink?email
// GET  /api/clients/ads-block?email
// POST /api/clients/ads-block {email, level}
// GET/POST /<prefix>/<subId>/ads-block — публичный селектор (без auth по subId)

import "net/http"

func (s *Server) getClientRouting(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().GetClientRouting(w, r)
}

func (s *Server) setClientRouting(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().SetClientRouting(w, r)
}

func (s *Server) setAllowRouting(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().SetAllowRouting(w, r)
}

func (s *Server) routingDeeplink(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().RoutingDeeplink(w, r)
}

func (s *Server) getClientAdsBlock(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().GetClientAdsBlock(w, r)
}

func (s *Server) setClientAdsBlock(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().SetClientAdsBlock(w, r)
}

// PublicClientAdsBlock — публичный селектор блокировки рекламы на странице
// подписки (GET/POST /<prefix>/<subId>/ads-block). Делегирует в clientsapi.
func (s *Server) PublicClientAdsBlock(w http.ResponseWriter, r *http.Request, subID string) {
	s.clientsAPI().PublicClientAdsBlock(w, r, subID)
}
