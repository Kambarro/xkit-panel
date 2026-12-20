package api

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
)

// Only a separate owner action may restart a serving node for a site migration.
func (s *Server) nodeMigrateSite(w http.ResponseWriter, r *http.Request) {
	id := s.confirmNodeMigration(w, r, "подключение сайта к REALITY")
	if id == "" {
		return
	}
	if !nodesapi.SiteMigrationEnabled {
		http.Error(w, nodesapi.SiteMigrationDeferred, http.StatusConflict)
		return
	}
	n := s.getNode(id)
	if n == nil {
		http.Error(w, "Нода не найдена", 404)
		return
	}
	if !nodesapi.SiteMigrationAvailable(*n) || s.awgCascadeNodeSet()[id] || surveyRunning(id) {
		http.Error(w, "Нужна свободная доменная нода с REALITY на TCP 443", 409)
		return
	}
	job, started := s.startApplyJob(id, "node_site", func() error {
		err := s.nodesAPI().MigrateNodeSite(id)
		if err != nil {
			s.store.AddEvent("node_site", "error", "Сайт ноды "+id+": "+err.Error(), "{}")
		} else {
			s.store.AddEvent("node_site", "ok", "Подтверждены HTTPS и туннель ноды "+id, "{}")
		}
		return err
	})
	if !started {
		http.Error(w, "Нода занята", 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, map[string]string{"id": id, "job_id": job, "status": "pending"})
}
