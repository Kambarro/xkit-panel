package api

// public_routing.go — HTTP-слой публичного роутинга клиента по subId.
// Логика — в internal/routingapi (шаг 2.3); вызывается из main.go /sub handler.
//
// GET /<prefix>/<subId>/routing → {mode, rules, allowed, default}
// POST {mode, rules} — клиент меняет свои правила (если allowed владельцем).

import (
	"net/http"
)

func (s *Server) PublicClientRouting(w http.ResponseWriter, r *http.Request, subID string) {
	s.routingAPI().PublicClientRouting(w, r, subID)
}
