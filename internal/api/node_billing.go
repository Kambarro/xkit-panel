package api

// node_billing.go — HTTP-слой трафик-бюджета ноды (биллинг хостера).
// Логика — в internal/nodesapi (шаг 2.7).

import (
	"net/http"
)

func (s *Server) nodeBilling(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().Billing(w, r)
}

func (s *Server) setNodeBilling(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().SetBilling(w, r)
}

func (s *Server) setNodeBillingWarning(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().SetBillingWarning(w, r)
}

func (s *Server) resetNodeBilling(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().ResetBilling(w, r)
}
