package api

// node_transport.go — HTTP/доменный мост смены каскадного транспорта ноды.
// Логика (apply на оба конца, откат, job) — в internal/nodesapi/transport.go
// (этап 1.4, шаг 2.7).
//
// POST /api/nodes/transport {id, transport} — 202 + job_id (смена 60–90с).

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func (s *Server) changeNodeTransport(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().ChangeTransport(w, r)
}

// applyTransport — переиспользуемое ядро смены транспорта (HTTP-хендлер и survey).
func (s *Server) applyTransport(nodeID string, tr tunnel.Transport) error {
	return s.nodesAPI().ApplyTransport(nodeID, tr)
}

// replaceMasterOutbound — единая точка сборки+записи outbound ноды на мастере.
func (s *Server) replaceMasterOutbound(nodeID string, tp tunnel.Params) error {
	return s.nodesAPI().ReplaceMasterOutbound(nodeID, tp)
}

// rebuildConfigClients — пересборка settings.clients всех user-inbound из БД.
func (s *Server) rebuildConfigClients(cfg map[string]any) {
	s.nodesAPI().RebuildConfigClients(cfg)
}
