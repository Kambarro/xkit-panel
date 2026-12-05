package api

// public_country.go — HTTP-слой публичного выбора страны на странице подписки.
// Логика (валидация/rate-limit/PushAssignment/откат по снапшоту, R-12) —
// в internal/clientsapi (шаг 2.4).
//
// GET/POST /<prefix>/<subId>/country

import "net/http"

func (s *Server) PublicClientCountry(w http.ResponseWriter, r *http.Request, subID string) {
	s.clientsAPI().PublicClientCountry(w, r, subID)
}
