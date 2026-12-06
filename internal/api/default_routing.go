package api

// default_routing.go — HTTP-слой дефолт-маршрутизации владельца.
// Логика перенесена в internal/routingapi (этап 1.4); методы Server оставлены
// тонкими обёртками, чтобы не менять таблицу маршрутов и тесты.
//
// GET /api/routing/default, POST /api/routing/default, POST /api/routing/default/reset.

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/routingapi"
)

func (s *Server) defaultRouting(w http.ResponseWriter, r *http.Request) {
	routingapi.New(s.store).DefaultRouting(w, r)
}

func (s *Server) resetDefaultRouting(w http.ResponseWriter, r *http.Request) {
	routingapi.New(s.store).ResetDefaultRouting(w, r)
}

func (s *Server) excludeApps(w http.ResponseWriter, r *http.Request) {
	routingapi.New(s.store).ExcludeApps(w, r)
}

func (s *Server) resetExcludeApps(w http.ResponseWriter, r *http.Request) {
	routingapi.New(s.store).ResetExcludeApps(w, r)
}
