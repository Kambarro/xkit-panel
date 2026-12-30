package api

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/securityapi"
)

func (s *Server) repairMasterSSHProtection(w http.ResponseWriter, r *http.Request) {
	id := s.confirmNodeMigration(w, r, "исправление Fail2ban")
	if id == "" {
		return
	}
	if id != "f2b" {
		http.Error(w, "Неверная проверка мастера", 400)
		return
	}
	s.confirmedMaintenance(w, id, "master_f2b", "Доктор: f2b · Fail2ban мастера", func() error { return securityapi.RepairMasterFail2ban(s.store) })
}

func (s *Server) repairNodeUFW(w http.ResponseWriter, r *http.Request) {
	id := s.confirmNodeMigration(w, r, "ограничение доступа к UDP")
	if id == "" {
		return
	}
	n := s.getNode(id)
	if n == nil {
		http.Error(w, "Нода не найдена", 404)
		return
	}
	if !n.Enabled || n.Health == "provisioning" || s.awgCascadeNodeSet()[id] || surveyRunning(id) {
		http.Error(w, "Нужна свободная активная нода", 409)
		return
	}
	s.confirmedMaintenance(w, id, "node_ufw", "Доктор: UFW ноды "+id, func() error { return s.nodesAPI().RepairNodeUFW(id) })
}

// Захват до 202, освобождение после проверки результата или отката, даже при потере HTTP-сессии.
func (s *Server) confirmedMaintenance(w http.ResponseWriter, id, kind, label string, run func() error) {
	job, msg := s.startMaintenance(id, kind, label, run)
	if msg != "" {
		http.Error(w, msg, 409)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	receipt := map[string]string{"id": id, "job_id": job, "status": "pending"}
	if kind == "transport" {
		receipt["kind"] = kind
	}
	writeJSON(w, receipt)
}

func (s *Server) startMaintenance(id, kind, label string, run func() error) (string, string) {
	release, err := panelUpdateAcquireLock()
	if err != nil {
		return "", "Не удалось получить блокировку обслуживания панели"
	}
	return s.startLockedMaintenance(id, kind, label, release, run)
}

// The caller transfers the lock, including on dispatch conflict.
func (s *Server) startLockedMaintenance(id, kind, label string, release func(), run func() error) (string, string) {
	job, started := s.startApplyJob(id, kind, func() error {
		defer release()
		err := run()
		if err != nil {
			s.store.AddEvent(kind, "error", label+": "+err.Error(), "{}")
		} else {
			s.store.AddEvent(kind, "ok", label+": операция завершена", "{}")
		}
		return err
	})
	if !started {
		release()
		return "", "Операция уже выполняется"
	}
	return job, ""
}
