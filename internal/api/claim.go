package api

// claim.go — HTTP-слой invite-ссылки и отвязки Telegram. Логика — в internal/clientsapi.
//
// POST /api/clients/claim-link {email}
// POST /api/clients/unlink-tg {email}

import "net/http"

func (s *Server) claimLink(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().ClaimLink(w, r)
}

func (s *Server) unlinkTG(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().UnlinkTG(w, r)
}
