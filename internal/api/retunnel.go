package api

// retunnel.go — смена транспорта туннеля существующей ноды БЕЗ удаления.
// УРОК (владелец): «не вижу где проверить транспорт до нод и выбрать подходящий».
// Старый маршрут использует ту же транзакцию, что и /nodes/transport:
// не переустанавливать Xray и не останавливать ноду до проверки TLS.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// POST /api/nodes/retunnel {id, tunnel} — сменить транспорт ноды.
func (s *Server) nodeRetunnel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID     string `json:"id"`
		Tunnel string `json:"tunnel"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.ID == "" || body.Tunnel == "" {
		http.Error(w, "id и tunnel обязательны", 400)
		return
	}
	valid := map[string]bool{"xhttp-reality": true, "reality": true, "ws-tls": true, "grpc-tls": true, "hysteria2": true}
	if !valid[body.Tunnel] {
		http.Error(w, "неизвестный транспорт: "+body.Tunnel, 400)
		return
	}
	n := s.getNode(body.ID)
	if n == nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	if err := s.nodesAPI().CheckTransportChange(n.ID); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	tr := canonicalTransport(body.Tunnel)
	if canonicalTransport(n.Tunnel) == tr {
		writeJSON(w, map[string]any{"ok": true, "unchanged": true})
		return
	}
	oldTunnel := n.Tunnel
	_, started := s.startApplyJob(n.ID, "node_retunnel", func() error {
		s.AddEventWithRollback("node_retunnel", "info", fmt.Sprintf("%s: смена транспорта %s → %s", n.Name, oldTunnel, body.Tunnel), RollbackSnapshot{
			Entity: "node", ID: n.ID, Action: "retunnel",
			Before: map[string]any{"id": n.ID, "tunnel": n.Tunnel, "tunnel_cfg": n.TunnelCfg, "country": n.Country, "enabled": n.Enabled},
		})
		if err := s.applyTransport(n.ID, tr); err != nil {
			s.store.AddEvent("node_retunnel", "error", err.Error(), "{}")
			return err
		}
		if s.ctrl != nil {
			s.ctrl.SyncRulesNow(context.Background())
		}
		s.store.AddEvent("node_retunnel", "ok", fmt.Sprintf("%s: транспорт сменён на %s", n.Name, body.Tunnel), "{}")
		return nil
	})
	if !started {
		http.Error(w, "Нода занята", http.StatusConflict)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "started": true, "from": oldTunnel, "to": body.Tunnel})
}
