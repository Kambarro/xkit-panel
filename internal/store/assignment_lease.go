package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"
)

// Only explicit Xray paths to a name require a runtime proof. The digest
// binds the proof to the exact persisted path, without retaining credentials.
type AssignmentPath struct {
	owner *Store
	key   [32]byte
}

type NodePathPreference struct {
	Mode, Active, Host, Transport string
	Port                          int
}

func (s *Store) BoundAssignmentPath(n Node, mtu int, p NodePathPreference) AssignmentPath {
	raw, _ := json.Marshal([]any{n.ID, n.Host, n.Port, n.SSHPort, n.Tunnel, n.TunnelCfg, mtu, p})
	return AssignmentPath{owner: s, key: sha256.Sum256(raw)}
}

type AssignmentLease struct {
	path  AssignmentPath
	until atomic.Pointer[time.Time]
}

func (p AssignmentPath) Lease(until time.Time) *AssignmentLease {
	l := &AssignmentLease{path: p}
	if !until.After(time.Now().Add(300 * time.Second)) {
		l.until.Store(&until)
	}
	return l
}

func (l *AssignmentLease) Revoke() {
	if l != nil {
		l.until.Store(nil)
	}
}

// Refresh can shorten an outstanding decision, never extend or revive it.
func (l *AssignmentLease) Shorten(until time.Time) {
	if l == nil {
		return
	}
	for {
		old := l.until.Load()
		if old == nil || !until.Before(*old) || l.until.CompareAndSwap(old, &until) {
			return
		}
	}
}

func (l *AssignmentLease) Matches(path AssignmentPath, now time.Time) bool {
	if l == nil || path != l.path || path.key == [32]byte{} {
		return false
	}
	until := l.until.Load()
	return until != nil && now.Before(*until) && now.UnixNano() < until.UnixNano()
}

const assignmentPathQuery = `SELECT n.id,n.host,n.port,n.ssh_port,n.tunnel,n.tunnel_cfg,COALESCE(n.mtu,0),
 COALESCE((SELECT value FROM settings WHERE key='mtu_default_node'),''),s.value
 FROM settings s JOIN nodes n ON s.key='node_path_v1:'||n.id
 WHERE NOT EXISTS(SELECT 1 FROM awg_cascades WHERE node_id=n.id AND enabled=1)`

// Snapshot once per plan, not once per client. The transaction repeats the
// same read after publication; a missing proof cannot opt out of this check.
func (s *Store) AssignmentPaths(ctx context.Context, id string) (map[string]AssignmentPath, error) {
	return s.assignmentPaths(ctx, s.db, id)
}

func (s *Store) assignmentPaths(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, id string) (map[string]AssignmentPath, error) {
	query := assignmentPathQuery
	var args []any
	if id != "" {
		query += " AND n.id=?"
		args = append(args, id)
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	paths := make(map[string]AssignmentPath)
	for rows.Next() {
		var n Node
		var pref, def string
		if err := rows.Scan(&n.ID, &n.Host, &n.Port, &n.SSHPort, &n.Tunnel, &n.TunnelCfg, &n.MTU, &def, &pref); err != nil {
			return nil, err
		}
		if _, err := netip.ParseAddr(n.Host); err == nil || n.Tunnel == "awg" {
			continue
		}
		var p NodePathPreference
		err := json.Unmarshal([]byte(pref), &p)
		if err == nil && p.Mode == "legacy" {
			continue
		}
		path := AssignmentPath{owner: s}
		if err == nil && (p.Active == "ipv4" || p.Active == "ipv6") && (p.Mode == p.Active || p.Mode == "auto" || p.Mode == "optimal") && p.Host == n.Host && p.Transport == n.Tunnel && p.Port == n.Port {
			if n.MTU < MTUMin || n.MTU > MTUMax {
				n.MTU, _ = strconv.Atoi(def)
				if n.MTU < MTUMin || n.MTU > MTUMax {
					n.MTU = MTUDefault
				}
			}
			path = s.BoundAssignmentPath(n, n.MTU, p)
		}
		paths[n.ID] = path
	}
	return paths, rows.Err()
}
