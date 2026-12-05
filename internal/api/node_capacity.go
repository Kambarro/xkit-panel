package api

// node_capacity.go — HTTP-слой ёмкости ноды. Логика — в internal/nodesapi (шаг 2.7).

import (
	"net/http"
)

func (s *Server) setNodeCapacity(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().SetCapacity(w, r)
}
