package api

// node_tunnel_edit.go — HTTP-слой структурированного редактора туннеля ноды.
// Логика (правки полей + применение на ОБА конца, откат) — в internal/nodesapi.
//
// GET  /api/nodes/tunnel?id= — параметры туннеля для формы
// POST /api/nodes/tunnel/update — правка полей (транспорт меняется отдельно)

import (
	"net/http"
)

func (s *Server) getNodeTunnel(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().Tunnel(w, r)
}

func (s *Server) updateNodeTunnel(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().UpdateTunnel(w, r)
}
