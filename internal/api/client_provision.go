package api

// client_provision.go — HTTP/application-мост выдачи и отзыва live-доступа.
// Логика — в internal/clientsapi/access.go (этап 1.4, шаг D2). A-03/A-04:
// API и бот ходят одним путём — Provision/Revoke.

import (
	"context"
)

// ProvisionClientAccess выдаёт клиенту live-доступ после UpsertClient в БД.
func (s *Server) ProvisionClientAccess(ctx context.Context, email string) error {
	return s.clientsAPI().ProvisionClientAccess(ctx, email)
}

// RevokeClientAccess полностью отзывает live-доступ, не удаляя строку clients.
func (s *Server) RevokeClientAccess(ctx context.Context, email string) error {
	return s.clientsAPI().RevokeClientAccess(ctx, email)
}
