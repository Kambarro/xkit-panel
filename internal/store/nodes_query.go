package store

import (
	"context"
	"database/sql"
	"fmt"
)

// Единая точка чтения нод/клиентов (архитектурное предложение п.2):
// раньше 20-колоночный SELECT ... FROM nodes был скопирован в 4 местах
// (store, balancer, api) — при изменении схемы любая копия тихо ломалась.
// Теперь список колонок и Scan живут здесь.

const nodeCols = `id,name,country,country_code,priority,price,host,port,ssh_port,tunnel,tunnel_cfg,health,health_fails,expiry,enabled,capacity,latency_ms,uptime_pct,quality_score,note,COALESCE(mtu,0),COALESCE(last_good_cfg,"")`

// scanNodes — общий Scan списка нод (nodeCols).
func scanNodes(rows *sql.Rows) ([]Node, error) {
	defer rows.Close()
	var out []Node
	for rows.Next() {
		var n Node
		var en int
		if err := rows.Scan(&n.ID, &n.Name, &n.Country, &n.CountryCode, &n.Priority, &n.Price,
			&n.Host, &n.Port, &n.SSHPort, &n.Tunnel, &n.TunnelCfg, &n.Health, &n.HealthFails,
			&n.Expiry, &en, &n.Capacity, &n.LatencyMs, &n.UptimePct, &n.QualityScore, &n.Note,
			&n.MTU, &n.LastGoodCfg, &n.Billing.LimitGB, &n.Billing.UsedBytes, &n.Billing.Threshold,
			&n.Billing.WarningPct, &n.Billing.DefaultWarningPct); err != nil {
			// Не глотаем: молча выпавшая нода = «ноды нет» для балансера и UI.
			return nil, fmt.Errorf("scan node: %w", err)
		}
		n.Enabled = en == 1
		out = append(out, n)
	}
	return out, rows.Err()
}

// AllNodesFull — все ноды с полным набором полей (включая note), порядок для UI.
func (s *Store) AllNodesFull() ([]Node, error) {
	return s.AllNodesFullContext(context.Background())
}
func (s *Store) AllNodesFullContext(ctx context.Context) ([]Node, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+nodeCols+`,traffic_limit_gb,traffic_used_bytes,billing_threshold,`+warningColumns+` FROM nodes ORDER BY country,priority`, DefaultNodeWarning)
	if err != nil {
		return nil, err
	}
	return scanNodes(rows)
}

// clientCols — единый список колонок клиента (Q-6): раньше он повторялся
// в GetClient/ExpiredClients/AllClients с расхождениями (mtu то есть, то нет).
const clientCols = `email,uuid,sub_id,name,country,country_code,expiry,quota_bytes,used_bytes,enabled,COALESCE(mtu,0)`

// scanClient — общий Scan клиента под clientCols.
func scanClient(sc interface{ Scan(...any) error }) (Client, error) {
	var c Client
	var en int
	if err := sc.Scan(&c.Email, &c.UUID, &c.SubID, &c.Name, &c.Country, &c.CountryCode,
		&c.Expiry, &c.QuotaBytes, &c.UsedBytes, &en, &c.MTU); err != nil {
		return Client{}, err
	}
	c.Enabled = en == 1
	return c, nil
}

// AllClients — все клиенты (без per-client вложенных запросов).
func (s *Store) AllClients() ([]Client, error) {
	return s.AllClientsContext(context.Background())
}

func (s *Store) AllClientsContext(ctx context.Context) ([]Client, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT email,uuid,sub_id,name,country,country_code,expiry,quota_bytes,used_bytes,enabled,mtu FROM clients ORDER BY email`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		var c Client
		var en int
		if err := rows.Scan(&c.Email, &c.UUID, &c.SubID, &c.Name, &c.Country, &c.CountryCode,
			&c.Expiry, &c.QuotaBytes, &c.UsedBytes, &en, &c.MTU); err != nil {
			return nil, fmt.Errorf("scan client: %w", err)
		}
		c.Enabled = en == 1
		out = append(out, c)
	}
	return out, rows.Err()
}

// NodeMTUs — MTU всех нод одним запросом (вместо NodeMTU в цикле: N+1).
func (s *Store) NodeMTUs() (map[string]int, error) {
	rows, err := s.db.Query(`SELECT id, COALESCE(mtu,0) FROM nodes`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var mtu int
		if err := rows.Scan(&id, &mtu); err != nil {
			return nil, fmt.Errorf("scan node mtu: %w", err)
		}
		out[id] = mtu
	}
	return out, rows.Err()
}

// AssignmentsByAllNodes — назначения, сгруппированные по ноде (вместо N запросов).
func (s *Store) AssignmentsByAllNodes() (map[string][]Assignment, error) {
	rows, err := s.db.Query(`SELECT email,country,node_id,rule_tag,status,failover_from FROM assignments`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]Assignment{}
	for rows.Next() {
		var a Assignment
		if err := rows.Scan(&a.Email, &a.Country, &a.NodeID, &a.RuleTag, &a.Status, &a.FailoverFrom); err != nil {
			return nil, fmt.Errorf("scan assignment: %w", err)
		}
		out[a.NodeID] = append(out[a.NodeID], a)
	}
	return out, rows.Err()
}
