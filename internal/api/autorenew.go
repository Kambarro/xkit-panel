package api

// autorenew.go — HTTP-слой автопродления. Логика — в internal/clientsapi.
//
// POST /api/clients/autorenew {email, mode, days, reset_traffic}
// GET  /api/clients/autorenew?email=...

import "net/http"

func (s *Server) setAutoRenew(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().SetAutoRenew(w, r)
}

func (s *Server) getAutoRenew(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().GetAutoRenew(w, r)
}
