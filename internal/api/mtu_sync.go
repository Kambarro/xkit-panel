package api

// Авто-досинхронизация MTU нод при старте панели (задача 1.2.4 #2).
//
// ПРОБЛЕМА: node-nl-7039 после MTU-фикса — в БД mtu>0, а в outbound мастера mtu=None
// (для неё MTU не применяли). Конфиг и БД разошлись → подписка/каскад работают на
// дефолте, событие «mtu ok» не появлялось.
//
// РЕШЕНИЕ: при старте панели (горутина, рядом с RestoreInbounds) перебираем ноды с
// xray-туннелем и mtu>0 в БД; если в config.json мастера у outbound ноды нет sockopt.mtu
// (или отличается) — переприменяем через reapplyNodeTunnel (атомарно, оба конца, с
// readback-проверкой). По одной ноде, без цикла повторов: провал → событие error и
// следующая нода. AWG-каскад не трогаем (это не xray-транспорт).

import (
	"fmt"
	"os"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// SyncNodeMTUs — досинхронизация MTU всех нод при старте панели.
// Безопасна: только xray-туннели с mtu>0 в БД и расходящимся конфигом мастера.
// Вызывается из main.go как go srv.SyncNodeMTUs().
func (s *Server) SyncNodeMTUs() {
	nodes, err := s.store.AllNodesFull()
	if err != nil {
		s.store.AddEvent("mtu", "error", fmt.Sprintf("авто-синхронизация MTU: ноды не загружены: %v", err), "{}")
		return
	}
	for _, n := range nodes {
		// только xray-туннели (awg — отдельный механизм, без туннеля — нечего синхронизировать)
		if n.Tunnel == "" || n.Tunnel == "awg" {
			continue
		}
		if n.MTU <= 0 {
			continue // в БД нет своего MTU — наследование дефолта, применять нечего
		}
		// R-17: UDP-транспорты (hysteria2) MTU через конфиг не применяют —
		// переприменение и событие «ok» были ложными. Пропускаем осознанно.
		if !canonicalTransport(n.Tunnel).MTUSupported() {
			if s.masterOutboundMTU(n.ID) != n.MTU {
				s.store.AddEvent("mtu", "info",
					fmt.Sprintf("нода %s: транспорт %s не поддерживает MTU (UDP) — досинхронизация не требуется", n.ID, n.Tunnel),
					fmt.Sprintf(`{"node":%q}`, n.ID))
			}
			continue
		}
		// RestoreAWGCascades runs concurrently. Never replace its SOCKS outbound by the fallback Xray transport.
		if _, c, err := s.activeNodeMTU(n.ID); err != nil || c != nil {
			continue
		}
		cfgMTU := s.masterOutboundMTU(n.ID)
		if cfgMTU < 0 || cfgMTU == n.MTU {
			continue // уже синхронно или нет однозначного TCP-выхода
		}
		s.store.AddEvent("mtu", "info",
			fmt.Sprintf("нода %s: досинхронизация MTU %d (в конфиге мастера %d)", n.ID, n.MTU, cfgMTU),
			fmt.Sprintf(`{"node":%q}`, n.ID))
		if err := s.reapplyNodeTunnel(n.ID); err != nil {
			// не циклимся: одна попытка, провал → событие error и следующая нода
			s.store.AddEvent("mtu", "error",
				fmt.Sprintf("нода %s: досинхронизация MTU не удалась: %v", n.ID, err),
				fmt.Sprintf(`{"node":%q}`, n.ID))
			continue
		}
		s.store.AddEvent("mtu", "ok",
			fmt.Sprintf("нода %s: MTU %d досинхронизирован на обоих концах", n.ID, n.MTU),
			fmt.Sprintf(`{"node":%q}`, n.ID))
	}
}

// masterOutboundMTU — sockopt.tcpMaxSeg outbound-а ноды в config.json мастера
// (0 если outbound или tcpMaxSeg отсутствует, -1 если менять нельзя). Ядро применяет MTU
// через tcpMaxSeg; восстанавливаем MTU по адресу из того же конфига.
func (s *Server) masterOutboundMTU(nodeID string) int {
	data, err := os.ReadFile(masterConfigPath)
	if err != nil {
		return -1
	}
	ob, err := tunnel.ReadMasterOutbound(data, nodeID)
	if err != nil || ob != nil && ob["protocol"] != "vless" {
		return -1 // Unknown or non-TCP outbound: never replace it during startup.
	}
	ss, _ := ob["streamSettings"].(map[string]any)
	sock, _ := ss["sockopt"].(map[string]any)
	v, ok := sock["tcpMaxSeg"].(float64)
	if !ok {
		return 0
	}
	settings, _ := ob["settings"].(map[string]any)
	host, _ := settings["address"].(string)
	return int(v) + (tunnel.Params{Host: host, ExplicitFamily: true}).TCPHeaderSize()
}
