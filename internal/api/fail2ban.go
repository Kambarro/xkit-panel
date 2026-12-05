package api

// fail2ban.go — HTTP-слой fail2ban. Логика (jail, статус, разбан, установка на
// ноде) — в internal/securityapi (этап 1.4, шаг 2.6).
//
// GET  /api/fail2ban[?node=id] — статус мастера/ноды + бан-лист.
// POST /api/fail2ban/unban {ip, node?} — разбанить IP.
// POST /api/fail2ban/setup {node} — установить/настроить на ноде.

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/securityapi"
)

// securityAPI собирает домен безопасности: SSH-исполнение берётся из api
// (домен нод), чтобы не дублировать логику доступа.
func (s *Server) securityAPI() *securityapi.API {
	return securityapi.New(securityapi.Deps{
		Store:  s.store,
		SSH:    func(host, script string) (string, error) { return s.sshToNode(host, script) },
		Domain: func() string { return s.domain },
	})
}

// InitFail2ban — установка/настройка fail2ban на мастере при старте панели.
func (s *Server) InitFail2ban() { s.securityAPI().InitFail2ban() }

func (s *Server) fail2banStatus(w http.ResponseWriter, r *http.Request) {
	s.securityAPI().Fail2banStatus(w, r)
}

func (s *Server) fail2banUnban(w http.ResponseWriter, r *http.Request) {
	s.securityAPI().Fail2banUnban(w, r)
}

func (s *Server) fail2banSetupNode(w http.ResponseWriter, r *http.Request) {
	s.securityAPI().Fail2banSetupNode(w, r)
}
