package api

// hwid.go — HTTP-слой HWID/IP-лимитов. Логика — в internal/clientsapi (шаг 2.4).
//
// POST /api/clients/hwid-limit {email, limit}
// GET  /api/clients/devices?email=...
// POST /api/clients/devices/remove {email, hwid}
// POST /api/clients/ip-limit {email, limit}

import "net/http"

func (s *Server) setHWIDLimit(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().SetHWIDLimit(w, r)
}

func (s *Server) clientDevices(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().ClientDevices(w, r)
}

func (s *Server) removeDevice(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().RemoveDevice(w, r)
}

func (s *Server) setIPLimit(w http.ResponseWriter, r *http.Request) {
	s.clientsAPI().SetIPLimit(w, r)
}
