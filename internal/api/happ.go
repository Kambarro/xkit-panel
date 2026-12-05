package api

// happ.go — HTTP-слой Happ cryptoLink. Логика — в internal/routingapi (шаг 2.3).
// GET /api/clients/crypto-link?email=... → {link, available}.

import (
	"net/http"
)

func (s *Server) clientCryptoLink(w http.ResponseWriter, r *http.Request) {
	s.routingAPI().ClientCryptoLink(w, r)
}
