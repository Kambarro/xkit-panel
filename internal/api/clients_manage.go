package api

// clients_manage.go — HTTP-слой управления клиентом (удаление, вкл/выкл,
// продление). Логика — в internal/clientsapi/manage.go (этап 1.4, шаг D1).

import (
	"net/http"
)

func (s *Server) deleteClient(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().DeleteClient(w, r)
}

func (s *Server) toggleClient(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().ToggleClient(w, r)
}

func (s *Server) renewClient(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().RenewClient(w, r)
}
