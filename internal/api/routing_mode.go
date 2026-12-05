package api

// routing_mode.go — HTTP-слой режима маршрутизации. Логика перенесена в
// internal/routingapi (этап 1.4, шаг 2.3); здесь только установка менеджера
// antifilter и тонкие обёртки с прежними именами для роутера и тестов.
//
// GET  /api/routing/mode → {mode, effective, has_nodes, margin, always, conflicts, categories, antifilter}
// POST /api/routing/mode {mode?, margin?, always?, dns?} — переключение/правила владельца.
// POST /api/routing/antifilter/refresh — принудительное обновление blocked-списков.

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/antifilter"
	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/routingapi"
)

// SetAntifilterManager — менеджер blocked-списков (ставится из main.go).
func (s *Server) SetAntifilterManager(m *antifilter.Manager) { s.afMgr = m }

// routingAPI собирает домен на текущее состояние Server: ctrl/afMgr/domain
// меняются в рантайме, поэтому передаём accessor'ы.
func (s *Server) routingAPI() *routingapi.API {
	return routingapi.NewDeps(routingapi.Deps{
		Store:  s.store,
		AF:     func() *antifilter.Manager { return s.afMgr },
		Ctrl:   func() *balancer.Controller { return s.ctrl },
		Domain: func() string { return s.domain },
	})
}

func (s *Server) routingMode(w http.ResponseWriter, r *http.Request) {
	s.routingAPI().RoutingMode(w, r)
}

func (s *Server) antifilterRefresh(w http.ResponseWriter, r *http.Request) {
	s.routingAPI().AntifilterRefresh(w, r)
}
