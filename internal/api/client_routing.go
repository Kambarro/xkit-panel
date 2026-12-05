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
