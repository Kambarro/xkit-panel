package api

// Детект ВНЕШНЕГО рестарта xray (наблюдение Ops 2026-11-26): systemctl restart
// xray мимо панели сносит горячие preset-inbound и per-user routing — подписки
// битые, клиенты DIRECT. Панель триггерила RestoreInbounds только на свой старт
// и свои рестарты. Здесь штатный health-watch: раз в 30с лёгкая gRPC-проба;
// смена состояния соединения (даун→ап ИЛИ просто оборванное соединение при
// живом API = процесс перезапущен) → Reconnect + RestoreInbounds.

import (
	"context"
	"time"
)

// xrayInboundExists — жив ли inbound с тегом (handler not found = снесён рестартом).
func (s *Server) xrayInboundExists(ctx context.Context, tag string) bool {
	return s.xray.InboundExists(ctx, tag)
}

// hotInboundMissing — ЛЮБОЙ enabled preset-inbound из БД отсутствует в живом xray.
// Детект состояния (не события): переживает сверхбыстрый рестарт между тиками.
// УРОК (Ops b737b05): первый по порту — персистентный config.json inbound
// (vless-reality), рестарт его НЕ сносит → проверять ВСЕ, а не «репрезентативный».
func (s *Server) hotInboundMissing(ctx context.Context) bool {
	ibs, _ := s.store.AllInbounds()
	for _, ib := range ibs {
		if !ib.Enabled || ib.Tag == "api-in" || ib.Tag == "api" || !userProto(ib.Protocol) {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		missing := !s.xrayInboundExists(pctx, ib.Tag)
		cancel()
		if missing {
			return true
		}
	}
	return false
}

// WatchXrayRestart — публичная точка запуска детекта внешнего рестарта xray.
func (s *Server) WatchXrayRestart(ctx context.Context) { s.watchXrayRestart(ctx) }

// watchXrayRestart — цикл детекта. Возвращается при отмене ctx (shutdown панели).
func (s *Server) watchXrayRestart(ctx context.Context) {
	s.watchXrayRestartEvery(ctx, 30*time.Second)
}

func (s *Server) watchXrayRestartEvery(ctx context.Context, interval time.Duration) {
	if s.xray == nil {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	var lastErr bool
	var misses int
	haveLast := false
	var lastDriftHeal time.Time // backoff для лечения дрейфа правил
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, err := s.xray.OnlineUsers(pctx)
		cancel()
		failed := err != nil
		if failed && ctx.Err() == nil {
			misses++
			if misses == 3 {
				s.store.AddEvent("xray_watch", "error", "Нет ответа от API Xray при трёх последовательных проверках", "{}")
			}
		} else {
			misses = 0
		}
		if !failed {
			actx, cancel := context.WithTimeout(ctx, managedAWGTimeout)
			s.restoreAWG(actx, true)
			cancel()
			s.reconcileManagedAWG(ctx)
		}
		// триггер: был даун → ожил, ИЛИ соединение оборвалось (рестарт процесса
		// рвёт gRPC даже если API уже снова слушает — missed-downtime окно),
		// ИЛИ горячий preset-inbound из БД пропал (сверхбыстрый рестарт, который
		// gRPC keepalive замаскировал до тика — состояние важнее события).
		restarted := false
		if haveLast && !failed {
			restarted = lastErr || s.xray.ConnBroken()
			if !restarted {
				restarted = s.hotInboundMissing(ctx)
			}
		}
		haveLast, lastErr = true, failed
		// reconcile-lite: правила могли потеряться без смены inbound (рестарт ядра
		// в окне между тиками). Лечим ТОЛЬКО правила (SyncRules), не гоняя полный
		// RestoreInbounds; backoff 2 минуты, чтобы сбойный конфиг не крутил цикл.
		if !restarted && !failed && s.ctrl != nil {
			rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
			missing := s.ctrl.RulesMissing(rctx)
			rcancel()
			if missing {
				if time.Since(lastDriftHeal) > 2*time.Minute {
					lastDriftHeal = time.Now()
					s.store.AddEvent("xray_watch", "warn", "per-user правила отсутствуют в ядре — восстанавливаю из БД", "{}")
					s.ctrl.SyncRules(context.Background())
				}
				continue // дрейф правил — не повод перезапускать inbound
			}
		}
		if !restarted {
			continue
		}
		s.store.AddEvent("xray_watch", "ok", "xray перезапущен извне — восстановление inbound/routing", "{}")
		_ = s.xray.Reconnect()
		s.RestoreInbounds()
		// BUG-фикс (B5): per-user правила живут в памяти xray и теряются при рестарте.
		// Без этого клиенты после внешнего рестарта уходят в catch-all (direct).
		if s.ctrl != nil {
			s.ctrl.SyncRules(context.Background())
		}
	}
}
