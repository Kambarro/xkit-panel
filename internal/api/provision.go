package api

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/auth"
	"github.com/kambarro/xkit-panel/internal/authapi"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// qrCode — PNG QR-код ссылки (для сканирования клиентским приложением).
// qrCode — PNG QR-код ссылки (хелпер живёт в httpx).
func (s *Server) qrCode(w http.ResponseWriter, r *http.Request) { httpx.QRCode(w, r) }

// changePassword — смена пароля админа (логика в internal/authapi).
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	s.authAPI().ChangePassword(w, r)
}

// authAPI собирает домен аутентификации на текущее состояние Server.
func (s *Server) authAPI() *authapi.API {
	return authapi.New(authapi.Deps{
		Store:          s.store,
		AuthUser:       s.auth.User,
		AuthMustChange: s.auth.MustChange,
		AuthChange:     s.auth.ChangePassword,
		VerifyPassword: auth.VerifyPassword,
	})
}

// addNode — добавить ноду: ПРОСТАЯ форма для не-технарей (концепция «для домохозяек»).
// Только IP/домен + пароль root + страна. Цена/приоритет НЕ спрашиваются (дефолт 0,
// балансировщик сам разруливает по тестам/нагрузке — это настройки балансира, не формы).
// Панель сама по SSH (sshpass) ставит Xray на ноде. 0 команд в терминале.
// SSH-ключ — опция для продвинутых (ssh_key путь), по умолчанию пароль.
func (s *Server) addNode(w http.ResponseWriter, r *http.Request) { s.nodesAPI().AddNode(w, r) }

// provisionNode — SSH-установка ноды (логика в internal/nodesapi/provision.go).
func (s *Server) provisionNode(nodeID, name, country, host string, sshPort, port int, tunnelType, sshUser, sshPass, sshKey string, code uint32) bool {
	return s.nodesAPI().ProvisionNode(nodeID, name, country, host, sshPort, port, tunnelType, sshUser, sshPass, sshKey, code)
}

// --- обёртки над nodesapi (шаг C1) ---

func (s *Server) addMasterOutbound(nodeID string, tp tunnel.Params) error {
	return s.nodesAPI().AddMasterOutbound(nodeID, tp)
}

func generateUniqueNodeID(st *store.Store, countryLower string) (string, error) {
	return nodesapi.GenerateUniqueNodeID(st, countryLower)
}


func (s *Server) deleteNode(w http.ResponseWriter, r *http.Request) { s.nodesAPI().DeleteNode(w, r) }

func (s *Server) removeMasterOutbound(nodeID string) { s.nodesAPI().RemoveMasterOutbound(nodeID) }
