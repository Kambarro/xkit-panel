package api

// countries.go — HTTP-слой справочника стран. Список и логика — в
// internal/routingapi (этап 1.4).
//
// GET /api/countries/reference — справочник (для autocomplete в формах ноды).
// BUG-01: был дубль маршрута /api/countries (перезатирал availableCountries).

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/routingapi"
)

func (s *Server) countries(w http.ResponseWriter, r *http.Request) {
	routingapi.New(s.store).Countries(w, r)
}
