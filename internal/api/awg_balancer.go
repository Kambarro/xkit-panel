package api

import (
	"fmt"
	"os"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// Привязка AWG-каскада к балансировщику (принцип проекта: «каскад как транспорт»).
// Балансировщик роутит клиентов на outbound с tag=nodeID. Для AWG заменяем этот outbound
// на SOCKS5 → 127.0.0.1:<socksPort> (локальный вход AWG-каскада). Существующие per-user/
// country-select правила балансировщика тогда гонят трафик через AWG-туннель → нода → интернет.
// При остановке каскада outbound возвращается к xray-транспорту ноды (tunnel_cfg).

// setMasterOutboundSOCKS — заменить outbound мастера tag=nodeID на SOCKS5 к AWG-каскаду.
func (s *Server) setMasterOutboundSOCKS(nodeID string, socksPort int) error {
	mob := map[string]any{
		"tag":      nodeID,
		"protocol": "socks",
		"settings": map[string]any{"address": "127.0.0.1", "port": socksPort},
	}
	if err := s.swapMasterOutbound(nodeID, mob); err != nil {
		s.store.AddEvent("awg_cascade", "error", fmt.Sprintf("нода %s: не удалось сохранить конфигурацию основного сервера: %v", nodeID, err), fmt.Sprintf(`{"node":%q}`, nodeID))
		return err
	}
	s.store.AddEvent("awg_cascade", "ok", fmt.Sprintf("нода %s: основной сервер направляет трафик через SOCKS5 каскада AWG, порт %d (балансировщик)", nodeID, socksPort), fmt.Sprintf(`{"node":%q}`, nodeID))
	return nil
}

// restoreMasterOutboundXray — вернуть outbound мастера tag=nodeID к xray-транспорту ноды.
func (s *Server) restoreMasterOutboundXray(nodeID string) {
	var host, tr, tunnelCfg string
	var port int
	if err := s.store.DB().QueryRow(`SELECT host,port,tunnel,tunnel_cfg FROM nodes WHERE id=?`, nodeID).Scan(&host, &port, &tr, &tunnelCfg); err != nil {
		return
	}
	if tr == "" || tr == "awg" {
		// нет xray-транспорта — просто убрать outbound (нода на AWG, xray-outbound не нужен)
		if err := s.swapMasterOutbound(nodeID, nil); err != nil {
			s.store.AddEvent("awg_cascade", "error", fmt.Sprintf("нода %s: не удалось сохранить конфигурацию основного сервера: %v", nodeID, err), fmt.Sprintf(`{"node":%q}`, nodeID))
		}
		return
	}
	tp := s.paramsFromCfg(tr, host, port, tunnelCfg)
	tp.MTU = s.store.NodeMTU(nodeID)
	mob, err := tp.MasterOutbound(nodeID)
	if err != nil {
		s.store.AddEvent("awg_cascade", "error", fmt.Sprintf("нода %s: настройка исходящего подключения: %v", nodeID, err), fmt.Sprintf(`{"node":%q}`, nodeID))
		return
	}
	if err := s.swapMasterOutbound(nodeID, mob); err != nil {
		s.store.AddEvent("awg_cascade", "error", fmt.Sprintf("нода %s: не удалось сохранить конфигурацию основного сервера: %v", nodeID, err), fmt.Sprintf(`{"node":%q}`, nodeID))
		return
	}
	s.store.AddEvent("awg_cascade", "ok", fmt.Sprintf("нода %s: основной сервер направляет трафик через Xray %s (каскад остановлен)", nodeID, tr), fmt.Sprintf(`{"node":%q}`, nodeID))
}

// swapMasterOutbound — заменить outbound tag=nodeID на mob (nil = удалить) +
// restart + sync rules. ЕДИНАЯ запись через rewriteMasterOutbound (атомарная).
// Возвращает ошибку записи — вызывающий решает, какое событие писать (ok/error).
func (s *Server) swapMasterOutbound(nodeID string, mob map[string]any) error {
	raw, err := os.ReadFile(masterConfigPath)
	if err != nil {
		return err
	}
	if _, err := tunnel.ReadMasterOutbound(raw, nodeID); err != nil {
		return err
	}
	return s.rewriteMasterOutbound(nodeID, mob)
}
