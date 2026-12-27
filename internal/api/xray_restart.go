package api

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/xray"
)

// restartXrayAndSync — рестарт xray с ОЖИДАНИЕМ готовности и повторным применением
// per-user правил. Правила живут в памяти xray через gRPC и теряются при рестарте,
// поэтому после каждого рестарта их нужно синхронизировать заново.
// УРОК (live): «config.json записан, но xray крутит старый конфиг» — файл новее
// процесса из-за записи без рестарта/гонки (рестарт раньше записи). Единая точка:
// запись конфига → этот рестарт. Фикс багов B1/B3.
//
// A-10: возвращает ошибку. Прежде версия только логировала провал restart/
// readiness и ничего не возвращала — rewriteMasterOutbound завершался nil даже
// при незапущенном Xray, и caller фиксировал успешный apply. Теперь ошибка
// доходит до caller (replaceMasterOutbound/applyTransport/provision).
// reconnectXray — шов для тестов R-19: по умолчанию настоящий gRPC-reconnect
// (dialReady ждёт до 8с на попытку, в тесте это лишние 40с). Прод-путь не меняется.
var reconnectXray = func(c *xray.Client) error { return c.Reconnect() }

func (s *Server) restartXrayAndSync() error {
	return s.runXrayAndSync(context.Background(), "restart")
}

func (s *Server) runXrayAndSync(ctx context.Context, action string) error {
	if err := exec.CommandContext(ctx, "systemctl", action, "xray").Run(); err != nil {
		log.Printf("restart xray: %v", err)
		s.store.AddEvent("xray_restart", "error", "рестарт xray: "+err.Error(), "{}")
		return fmt.Errorf("рестарт xray: %w", err)
	}
	// ждём active (до ~10с) — иначе Reconnect/SyncRules уйдут в мёртвый сокет
	active := false
	for i := 0; i < 34; i++ {
		time.Sleep(300 * time.Millisecond)
		if out, err := exec.CommandContext(ctx, "systemctl", "is-active", "xray").Output(); err == nil && strings.TrimSpace(string(out)) == "active" {
			active = true
			break
		}
	}
	if !active {
		s.store.AddEvent("xray_restart", "error", "xray не поднялся после рестарта — проверь config.json", "{}")
		return fmt.Errorf("xray не поднялся после рестарта (config.json невалиден или упал)")
	}
	if s.xray != nil {
		var lastErr error
		reconnected := false
		for i := 0; i < 5; i++ {
			if err := reconnectXray(s.xray); err == nil {
				reconnected = true
				break
			} else {
				lastErr = err
			}
			time.Sleep(400 * time.Millisecond)
		}
		// R-19: прежде после 5 неудачных попыток функция возвращала nil —
		// caller фиксировал «применено», хотя управление xray потеряно.
		if !reconnected {
			s.store.AddEvent("xray_restart", "error",
				fmt.Sprintf("xray запущен, но gRPC не подключился за 5 попыток: %v", lastErr), "{}")
			return fmt.Errorf("xray: gRPC подключение не восстановлено после рестарта: %w", lastErr)
		}
		if action == "start" {
			if s.ctrl == nil {
				return fmt.Errorf("Нет подтверждения маршрутов")
			}
			if err := s.ctrl.SyncRulesChecked(ctx); err != nil {
				return err
			}
			s.RestoreInbounds()
			if !s.fleetMasterReady(ctx) {
				return fmt.Errorf("Проверьте клиентов и маршруты Xray")
			}
			return nil
		}
		if s.ctrl != nil {
			s.ctrl.SyncRulesNow(context.Background())
		}
	}
	go s.RestoreInbounds() // рестарт убивает горячие preset-inbound — восстановить
	return nil
}
