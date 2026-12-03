package api

import (
	"context"
	"log"
	"os/exec"
	"strings"
	"time"
)

// restartXrayAndSync — рестарт xray с ОЖИДАНИЕМ готовности и повторным применением
// per-user правил. Правила живут в памяти xray через gRPC и теряются при рестарте,
// поэтому после каждого рестарта их нужно синхронизировать заново.
// УРОК (live): «config.json записан, но xray крутит старый конфиг» — файл новее
// процесса из-за записи без рестарта/гонки (рестарт раньше записи). Единая точка:
// запись конфига → этот рестарт. Фикс багов B1/B3.
func (s *Server) restartXrayAndSync() {
	if err := exec.Command("systemctl", "restart", "xray").Run(); err != nil {
		log.Printf("restart xray: %v", err)
		s.store.AddEvent("xray_restart", "error", "рестарт xray: "+err.Error(), "{}")
		return
	}
	// ждём active (до ~10с) — иначе Reconnect/SyncRules уйдут в мёртвый сокет
	active := false
	for i := 0; i < 34; i++ {
		time.Sleep(300 * time.Millisecond)
		if out, err := exec.Command("systemctl", "is-active", "xray").Output(); err == nil && strings.TrimSpace(string(out)) == "active" {
			active = true
			break
		}
	}
	if !active {
		s.store.AddEvent("xray_restart", "error", "xray не поднялся после рестарта — проверь config.json", "{}")
		return
	}
	if s.xray != nil {
		for i := 0; i < 5; i++ {
			if err := s.xray.Reconnect(); err == nil {
				if s.ctrl != nil {
					s.ctrl.SyncRulesNow(context.Background())
				}
				break
			}
			time.Sleep(400 * time.Millisecond)
		}
	}
	go s.RestoreInbounds() // рестарт убивает горячие preset-inbound — восстановить
}