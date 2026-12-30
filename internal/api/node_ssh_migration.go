package api

import (
	"encoding/json/v2"
	"errors"
	"mime"
	"net/http"
	"strings"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
)

// Снимок только после успешного MigrateLegacySSH: запись в БД опережает финальную проверку SSH.
func (s *Server) completedSSHPort(id string) (int, error) {
	n := s.getNode(id)
	if n == nil || n.SSHPort < 10000 || nodesapi.IsReservedSSHPort(n.SSHPort) {
		return 0, errors.New("новый SSH-порт не подтверждён")
	}
	return n.SSHPort, nil
}

func confirmedApply(kind string) bool {
	return kind == "ssh" || kind == "cover" || kind == "transport" || kind == "mtu" || kind == "node_ssh" || kind == "node_site" || kind == "node_ufw" || kind == "master_f2b" || kind == "doctor" || kind == "node_toggle"
}

func migrationJobStatus(id, jobID string) map[string]any {
	j := lookupApplyJob(id)
	if j == nil || !confirmedApply(j.kind) || jobID == "" || j.jobID != jobID {
		return map[string]any{"id": id, "status": "unknown", "done": false}
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	resp := map[string]any{"id": id, "job_id": jobID, "kind": j.kind, "done": j.done, "status": "pending"}
	switch {
	case j.failed:
		resp["status"], resp["error"] = "error", j.err
	case j.done && j.kind == "transport":
		resp["status"], resp["port"], resp["transport"] = "applied", j.port, j.transport
	case j.done && j.kind == "mtu":
		resp["status"], resp["mtu"], resp["transport"] = "applied", j.mtu, j.transport
	case j.done && j.kind != "node_ssh":
		resp["status"] = "applied"
	case j.done && j.sshPort != 0:
		resp["status"], resp["ssh_port"] = "applied", j.sshPort
	}
	return resp
}

// POST /api/nodes/migrate-ssh {id, confirm:true}
func (s *Server) nodeMigrateSSH(w http.ResponseWriter, r *http.Request) {
	id := s.confirmNodeMigration(w, r, "смену SSH-порта")
	if id == "" {
		return
	}
	n := s.getNode(id)
	if n == nil {
		http.Error(w, "Нода не найдена", http.StatusNotFound)
		return
	}
	if !n.Enabled || n.SSHPort != 22 || n.Health == "provisioning" || surveyRunning(n.ID) {
		http.Error(w, "Для смены порта нужна включённая нода с SSH на 22 без установки и проверки транспортов", http.StatusConflict)
		return
	}
	jobID, started := s.startApplyJob(n.ID, "node_ssh", func() error {
		return s.nodesAPI().MigrateLegacySSH(n.ID)
	})
	if !started {
		http.Error(w, "Нода занята", http.StatusConflict)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, map[string]string{"id": n.ID, "job_id": jobID, "status": "pending"})
}

func (s *Server) ownerSessionStatus(r *http.Request) int {
	if s.auth == nil || r.Context().Value(apiKeyCtxKey{}) != nil || len(r.Header.Values("Authorization")) != 0 {
		return http.StatusForbidden
	}
	user := s.auth.User(r)
	if user == "" {
		return http.StatusUnauthorized
	}
	if user != s.auth.AdminUsername() || s.auth.MustChange(user) {
		return http.StatusForbidden
	}
	return http.StatusOK
}

func (s *Server) requireOwnerSession(w http.ResponseWriter, r *http.Request) bool {
	switch s.ownerSessionStatus(r) {
	case http.StatusOK:
		return true
	case http.StatusUnauthorized:
		http.Error(w, "Требуется вход в панель", http.StatusUnauthorized)
	default:
		http.Error(w, "Требуется сессия администратора", http.StatusForbidden)
	}
	return false
}

// requireOwnerJSON проверяет источник запроса и сессию владельца после смены пароля.
func (s *Server) requireOwnerJSON(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "Требуется POST", http.StatusMethodNotAllowed)
		return false
	}
	if !s.requireOwnerSession(w, r) {
		return false
	}

	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if len(r.Header.Values("Content-Type")) != 1 || err != nil || media != "application/json" {
		http.Error(w, "Требуется application/json", http.StatusUnsupportedMediaType)
		return false
	}
	return samePanelOrigin(w, r)
}
func samePanelOrigin(w http.ResponseWriter, r *http.Request) bool {
	if origins := r.Header.Values("Origin"); len(origins) > 0 {
		scheme := "http://"
		proxyHTTPS := r.Header.Get("X-Forwarded-Proto") == "https"
		if r.TLS != nil || proxyHTTPS {
			scheme = "https://"
		}
		// nginx передаёт $host без порта с обоих входов панели (443 и 8443).
		via8443 := proxyHTTPS && !strings.Contains(r.Host, ":") && strings.EqualFold(origins[0], "https://"+r.Host+":8443")
		if len(origins) != 1 || !(strings.EqualFold(origins[0], scheme+r.Host) || via8443) {
			http.Error(w, "Недопустимый источник запроса", http.StatusForbidden)
			return false
		}
	}
	return true
}

func (s *Server) confirmNodeMigration(w http.ResponseWriter, r *http.Request, action string) string {
	if !s.requireOwnerJSON(w, r) {
		return ""
	}
	var req struct {
		ID      string `json:"id"`
		Confirm bool   `json:"confirm"`
	}
	err := json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 4096), &req, json.RejectUnknownMembers(true))
	if err != nil || strings.TrimSpace(req.ID) == "" || !req.Confirm {
		http.Error(w, "Укажите id ноды и подтвердите "+action, http.StatusBadRequest)
		return ""
	}
	return req.ID
}
