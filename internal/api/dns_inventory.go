package api

import (
	"context"
	"crypto/sha256"
	"net/http"
)

// Only the label, ID and capabilities leave the server. An authenticated
// request is not permission to export the tunnel or access configuration.
type dnsTarget struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	AWG     bool   `json:"awg"`
}

type dnsTargetIdentity struct {
	Host, Transport     string
	Created             int64
	Port, SSH, PeerPort int
	AWG                 bool
	Config              [32]byte
	Peer                string
}

func (s *Server) dnsIdentity(ctx context.Context, id string) (dnsTargetIdentity, error) {
	var n dnsTargetIdentity
	var cfg string
	err := s.store.DB().QueryRowContext(ctx, `SELECT n.host,n.tunnel,n.created_at,n.port,n.ssh_port,n.tunnel_cfg,
 coalesce(a.port,0),coalesce(a.node_pub,''),a.node_id IS NOT NULL FROM nodes n
 LEFT JOIN awg_cascades a ON a.node_id=n.id AND a.enabled=1
 WHERE n.id=? AND n.enabled=1 AND n.health<>'provisioning'`, id).Scan(&n.Host, &n.Transport, &n.Created, &n.Port, &n.SSH, &cfg, &n.PeerPort, &n.Peer, &n.AWG)
	n.Config = sha256.Sum256([]byte(cfg))
	return n, err
}

func (s *Server) listDNSTargets(ctx context.Context) ([]dnsTarget, error) {
	rows, err := s.store.DB().QueryContext(ctx, `SELECT n.id,n.name,n.enabled AND n.health<>'provisioning',EXISTS(SELECT 1 FROM awg_cascades a WHERE a.node_id=n.id AND a.enabled=1)
 FROM nodes n ORDER BY n.priority,n.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	nodes := []dnsTarget{}
	for rows.Next() {
		var n dnsTarget
		if err := rows.Scan(&n.ID, &n.Name, &n.Enabled, &n.AWG); err != nil {
			return nil, err
		}
		nodes = append(nodes, n)
	}
	return nodes, rows.Err()
}

func (s *Server) dnsTargets(w http.ResponseWriter, r *http.Request) {
	if !s.requireDNSCheck(w, r) {
		return
	}
	nodes, err := s.listDNSTargets(r.Context())
	if err != nil {
		http.Error(w, "inventory unavailable", 503)
		return
	}
	writeJSON(w, map[string]any{"nodes": nodes})
}
