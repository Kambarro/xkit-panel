package api

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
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
	s.confirmedMaintenance(w, id, "node_site", "Сайт ноды "+id, func() error {
		cfg := panelupdate.RecoveryConfig{DB: restoreDBPath(), HealthURL: s.HealthURL(), Result: s.resultPath()}
		if err := panelupdate.CheckSiteBaseline(cfg, s.store.DB()); err != nil {
			return err
		}
		return s.nodesAPI().MigrateNodeSite(id)
	})
}
