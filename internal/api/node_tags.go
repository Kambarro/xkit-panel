package api

// node_tags.go — HTTP-слой тегов и массовых операций с нодами.
// Логика — в internal/nodesapi (шаг 2.7).
//
// POST /api/nodes/tags, /api/nodes/bulk-delete, /api/nodes/bulk-enable,
// GET  /api/nodes/by-tag?tag=, /api/nodes/delete-expired

import (
	"net/http"
)

func (s *Server) setNodeTags(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().SetTags(w, r)
}

func (s *Server) nodesByTag(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().ByTag(w, r)
}

func (s *Server) bulkDeleteNodes(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().BulkDelete(w, r)
}

func (s *Server) bulkEnableNodes(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().BulkEnable(w, r)
}

func (s *Server) deleteExpiredNodes(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().DeleteExpired(w, r)
}
