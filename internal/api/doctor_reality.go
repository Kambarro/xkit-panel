package api

// doctor_reality.go — HTTP/доменная обвязка починки REALITY-якоря.
// Логика (восстановление записи из config.json, генерация якоря, включение в
// живом Xray) — в internal/realityanchor (этап 1.4, шаг 2.6).

import (
	"context"
	"errors"
	"net/http"

	"github.com/kambarro/xkit-panel/internal/realityanchor"
	"github.com/kambarro/xkit-panel/internal/store"
)

const realityAnchorTag = "vless-reality"

// errNoXray — единая ошибка «нет соединения с Xray» для этого файла.
var errNoXray = errors.New("xray gRPC недоступен")

// realityAnchorAPI собирает домен якоря из текущего состояния Server.
func (s *Server) realityAnchorAPI() *realityanchor.API {
	return realityanchor.New(realityanchor.Deps{
		Store:  s.store,
		Tag:    realityAnchorTag,
		Domain: func() string { return s.domain },
		// путь читается на каждый вызов: тесты подменяют masterConfigPath
		ConfigPath: func() string { return masterConfigPath },
		AddInbound: func(ctx context.Context, inboundJSON string) error {
			if s.xray == nil {
				return errNoXray
			}
			return s.xray.AddInbound(ctx, inboundJSON)
		},
		InboundExists:    func(ctx context.Context, tag string) bool { return s.xrayInboundExists(ctx, tag) },
		BuildInboundJSON: buildInboundJSON,
		AddClients:       s.addClientsToInbound,
		SyncFirewall:     s.syncFirewall,
		RestoreOnly:      true,
	})
}

// fixReality включает якорь не только в SQLite, но и в работающем Xray.
func (s *Server) fixReality(r *http.Request) error {
	if s.xray == nil {
		return errNoXray
	}
	if _, err := s.xray.HasInboundTag(r.Context(), realityAnchorTag); err != nil {
		return err
	}
	if s.doctorRealityReady(r.Context()) {
		return nil
	}
	if err := s.realityAnchorAPI().Fix(r); err != nil {
		return err
	}
	if !s.doctorRealityReady(r.Context()) {
		return errors.New("Доступ через REALITY не подтверждён")
	}
	return nil
}

var _ = store.Inbound{}
