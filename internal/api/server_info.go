package api

// server_info.go — GET /api/server/info: сводка «О сервере» для UI/бота.
// ssh_port из settings (main.go читает /var/lib/xkit-panel/ssh_port при старте)
// или из файла; НЕ меняет sshd — только отображение.

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/systemapi"
)

// publicIP — внешний IP мастера (кешированный в systemapi, TTL 10 мин).
// Используется и /api/server/info, и restrict authorized_keys ноды (nodesAPI).
func (s *Server) publicIP() string {
	return systemapi.FetchPublicIP()
}

// serverInfo — GET /api/server/info → {ssh_port, domain, public_ip,
// panel_version, os, kernel, install_date}.
func (s *Server) serverInfo(w http.ResponseWriter, r *http.Request) {
	sshPort := s.store.GetSetting("ssh_port", "")
	if sshPort == "" {
		sshPort = systemapi.SSHPortFromFile()
	}
	if sshPort == "" {
		sshPort = "22"
	}
	httpx.WriteJSON(w, map[string]any{
		"ssh_port":      sshPort,
		"domain":        s.domain,
		"public_ip":     s.publicIP(),
		"panel_version": s.version,
		"os":            systemapi.OSRelease(),
		"kernel":        systemapi.KernelVersion(),
		"install_date":  systemapi.InstallDate(),
	})
}
