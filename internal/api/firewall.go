package api

// firewall.go — HTTP-слой UFW: актуальные порты панели, сверка при старте и по
// кнопке. Логика — в internal/firewallapi (этап 1.4, шаг 2.6).

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/firewallapi"
	"github.com/kambarro/xkit-panel/internal/systemapi"
)

func (s *Server) firewallAPI() *firewallapi.API {
	return firewallapi.New(firewallapi.Deps{
		Store: s.store, DispatcherTag: dispatcherTag,
		Owner: s.canPublishNodeSite, InstalledSSH: systemapi.SSHPortFromFile,
	})
}

// neededPorts — актуальный набор портов, которые панель держит открытыми.
func (s *Server) neededPorts() map[int]string { return s.firewallAPI().NeededPorts() }

// syncFirewall — привести UFW к актуальным портам (после операций с протоколами).
func (s *Server) syncFirewall() { s.firewallAPI().Sync() }

// InitFirewall — базовая политика + сверка при старте панели.
func (s *Server) InitFirewall() { s.firewallAPI().Init() }

// GET /api/firewall — статус UFW + какие порты открыты панелью.
func (s *Server) firewallStatus(w http.ResponseWriter, r *http.Request) {
	s.firewallAPI().Status(w, r)
}

// POST /api/firewall/sync — принудительная сверка.
func (s *Server) firewallSync(w http.ResponseWriter, r *http.Request) {
	s.firewallAPI().SyncNow(w, r)
}
