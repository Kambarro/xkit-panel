package api

// node_settings.go — HTTP-слой настроек ноды. Логика — в internal/nodesapi (шаг 2.7).
//
// POST /api/nodes/settings {id, priority?, price?, country?, name?, expiry_date?, note?}
// POST /api/nodes/toggle {id, enabled}

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/store"
)

func (s *Server) nodeSettings(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().Settings(w, r)
}

func (s *Server) nodeToggle(w http.ResponseWriter, r *http.Request) {
	s.nodesAPI().Toggle(w, r)
}

func (s *Server) getNode(id string) *store.Node {
	rows, err := s.store.DB().Query(`SELECT id,name,country,country_code,priority,price,host,port,ssh_port,tunnel,tunnel_cfg,health,health_fails,expiry,enabled,capacity,latency_ms,uptime_pct,quality_score,note FROM nodes WHERE id=?`, id)
	if err != nil {
		return nil
	}
	defer rows.Close()
	if !rows.Next() {
		return nil
	}
	var n store.Node
	var en int
	if err := rows.Scan(&n.ID, &n.Name, &n.Country, &n.CountryCode, &n.Priority, &n.Price, &n.Host, &n.Port, &n.SSHPort, &n.Tunnel, &n.TunnelCfg, &n.Health, &n.HealthFails, &n.Expiry, &en, &n.Capacity, &n.LatencyMs, &n.UptimePct, &n.QualityScore, &n.Note); err != nil {
		return nil
	}
	n.Enabled = en == 1
	return &n
}
