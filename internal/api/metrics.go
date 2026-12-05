package api

// metrics.go — HTTP-слой истории метрик. Логика (агрегаты, дельта счётчиков,
// даунсэмпл, периоды) — в internal/systemapi/metrics.go (шаг 2.5).
//
// GET /api/metrics?period=5m|1h|12h|24h|7d|30d

import "net/http"

func (s *Server) metricsHistory(w http.ResponseWriter, r *http.Request) {
	s.systemAPI().MetricsHistory(w, r)
}
