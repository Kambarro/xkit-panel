package api

// system.go — HTTP-слой системного домена (версии компонентов, перезапуск
// сервисов). Логика — в internal/systemapi (этап 1.4, шаг 2.5).
//
// GET  /api/system/versions — текущие + последние доступные версии.
// POST /api/system/restart {service} — перезапуск panel/xray/nginx/all.

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/systemapi"
)

// systemAPI собирает домен на текущее состояние Server: xray-клиент ставится
// в рантайме, поэтому reconnect и восстановление inbound — функции.
func (s *Server) systemAPI() *systemapi.API {
	return systemapi.New(systemapi.Deps{
		Store:   s.store,
		Version: s.version,
		RestartXray: func() {
			// ошибку логирует сам restartXrayAndSync; для «перезапустить всё» важен факт попытки
			_ = s.restartXrayAndSync()
		},
		XrayReconnect: func() {
			if s.xray != nil {
				s.xray.Reconnect()
			}
		},
		RestoreInbounds: s.RestoreInbounds,
	})
}

func (s *Server) systemVersions(w http.ResponseWriter, r *http.Request) {
	s.systemAPI().Versions(w, r)
}

func (s *Server) systemRestart(w http.ResponseWriter, r *http.Request) {
	s.systemAPI().Restart(w, r)
}
