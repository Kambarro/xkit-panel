package api

// antifilter_sub.go — HTTP-слой blocked-наборов для подписок.
// Логика — в internal/routingapi (шаг 2.3).

import (
	"github.com/kambarro/xkit-panel/internal/store"
	"net/http"

	"github.com/kambarro/xkit-panel/internal/subscription"
)

// ServeAntifilterBlocked — blocked-наборы для клиентских подписок (без auth,
// случайный subId как у подписки). Вызывается из main.go /<prefix>/<id>/antifilter/<kind>.
func (s *Server) ServeAntifilterBlocked(w http.ResponseWriter, r *http.Request, subID, kind string) {
	s.routingAPI().ServeAntifilterBlocked(w, r, subID, kind)
}

func (s *Server) SubscriptionAntifilter(p store.SubscriptionPolicy) *subscription.AntifilterRules {
	return s.routingAPI().SubscriptionAntifilter(p.Mode, p.Always)
}

// AntifilterSubscriptionRules — mode-aware набор для генераторов подписок.
func (s *Server) AntifilterSubscriptionRules(hasNodes bool) *subscription.AntifilterRules {
	return s.routingAPI().AntifilterSubscriptionRules(hasNodes)
}
