package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
)

const (
	exitDNSMaster   = "exit_dns_master_v1"
	exitDNSCommon   = "exit_dns_common_v1"
	exitDNSNode     = "exit_dns_node_v1:"
	exitDNSDecision = "exit_dns_decision_v1:"
)

// NodeDNSWritableSQL is evaluated in the UPDATE itself: a DNS intent can
// become durable between the HTTP preflight and the write to nodes.
const NodeDNSWritableSQL = `NOT EXISTS (SELECT 1 FROM settings WHERE key='` + exitDNSDecision + `' || nodes.id)`

type dnsQuery interface{ QueryRow(string, ...any) *sql.Row }

func pendingExitDNS(db dnsQuery, id string) (bool, error) {
	var pending bool
	if db.QueryRow(`SELECT EXISTS(SELECT 1 FROM settings WHERE key=?)`, exitDNSDecision+id).Scan(&pending) != nil {
		return true, errExitDNS
	}
	return pending, nil
}

// Even an unreadable decision fences writes; it is not an implicit abort.
func (s *Store) PendingExitDNS(id string) (bool, error) {
	if s == nil || s.db == nil {
		return true, errExitDNS
	}
	return pendingExitDNS(s.db, id)
}

var errExitDNS = errors.New("не удалось подтвердить настройки DNS выхода")

type ExitDNSPolicy struct {
	Master    []string            `json:"master"`
	Common    []string            `json:"common"`
	Overrides map[string][]string `json:"overrides"`
}

// A new common list is only an offer. Rebuilds must use the last per-node receipt.
type exitDNSReceipt struct {
	Identity string   `json:"identity"`
	Override []string `json:"override"`
	Applied  []string `json:"applied"`
}

func exitDNSIdentity(id, host string, created int64) string {
	// A transport or MTU change can rotate every tunnel key on the same host.
	return fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%q/%q/%d", id, host, created)))
}

func readExitDNSReceipt(id, host string, created int64, raw sql.NullString) (exitDNSReceipt, error) {
	var r exitDNSReceipt
	identity := exitDNSIdentity(id, host, created)
	if raw.Valid {
		if json.Unmarshal([]byte(raw.String), &r) != nil || r.Identity == "" {
			return r, errExitDNS
		}
		canonical, _ := json.Marshal(r)
		if string(canonical) != raw.String || ValidateExitDNS(r.Override) != nil || ValidateExitDNS(r.Applied) != nil {
			return r, errExitDNS
		}
		if r.Identity == identity {
			return r, nil
		}
	}
	return exitDNSReceipt{Identity: identity}, nil
}

// EffectiveExitDNS returns only committed servers. Empty means the caller's
// historical default (different in Xray and AWG), never the latest template.
func (s *Store) EffectiveExitDNS(id string) ([]string, error) {
	if id == "" {
		raw, err := s.GetSettingChecked(exitDNSMaster, "[]")
		if err != nil {
			return nil, errExitDNS
		}
		return parseExitDNS(raw)
	}
	var host string
	var created int64
	var raw sql.NullString
	if err := s.db.QueryRow(`SELECT n.host,n.created_at,s.value FROM nodes n LEFT JOIN settings s ON s.key=? WHERE n.id=?`, exitDNSNode+id, id).Scan(&host, &created, &raw); err != nil {
		return nil, errExitDNS
	}
	r, err := readExitDNSReceipt(id, host, created, raw)
	if err != nil {
		return nil, err
	}
	return r.Applied, nil
}

func parseExitDNS(raw string) ([]string, error) {
	var servers []string
	if json.Unmarshal([]byte(raw), &servers) != nil || servers == nil || ValidateExitDNS(servers) != nil {
		return nil, errExitDNS
	}
	return servers, nil
}

// Proposed is for preview only. Remove the override key to resume inheritance.
func (p ExitDNSPolicy) Proposed(id string) []string {
	if id == "" {
		return slices.Clone(p.Master)
	}
	if v, ok := p.Overrides[id]; ok {
		return slices.Clone(v)
	}
	return slices.Clone(p.Common)
}

func (p ExitDNSPolicy) equal(q ExitDNSPolicy) bool {
	return slices.Equal(p.Master, q.Master) && slices.Equal(p.Common, q.Common) && maps.EqualFunc(p.Overrides, q.Overrides, slices.Equal[[]string])
}

type exitDNSState struct {
	policy ExitDNSPolicy
	nodes  map[string]exitDNSReceipt
}

func readExitDNS(tx *sql.Tx) (exitDNSState, error) {
	var state exitDNSState
	var master, common string
	if err := tx.QueryRow(`SELECT COALESCE((SELECT value FROM settings WHERE key=?),'[]'),COALESCE((SELECT value FROM settings WHERE key=?),'[]')`, exitDNSMaster, exitDNSCommon).Scan(&master, &common); err != nil {
		return state, errExitDNS
	}
	var err error
	if state.policy.Master, err = parseExitDNS(master); err != nil {
		return state, err
	}
	if state.policy.Common, err = parseExitDNS(common); err != nil {
		return state, err
	}
	state.policy.Overrides = make(map[string][]string)
	state.nodes = make(map[string]exitDNSReceipt)
	rows, err := tx.Query(`SELECT n.id,n.host,n.created_at,s.value FROM nodes n LEFT JOIN settings s ON s.key=?||n.id`, exitDNSNode)
	if err != nil {
		return state, errExitDNS
	}
	defer rows.Close()
	for rows.Next() {
		var id, host string
		var created int64
		var raw sql.NullString
		if rows.Scan(&id, &host, &created, &raw) != nil {
			return state, errExitDNS
		}
		r, e := readExitDNSReceipt(id, host, created, raw)
		if e != nil {
			return state, e
		}
		state.nodes[id] = r
		if len(r.Override) > 0 {
			state.policy.Overrides[id] = r.Override
		}
	}
	if rows.Err() != nil {
		return state, errExitDNS
	}
	return state, nil
}

func (s *Store) ExitDNSPolicy() (ExitDNSPolicy, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return ExitDNSPolicy{}, errExitDNS
	}
	defer tx.Rollback()
	state, err := readExitDNS(tx)
	if err != nil {
		return ExitDNSPolicy{}, err
	}
	return state.policy, nil
}

// SaveExitDNSPolicy is a CAS on configured values. Master is already committed;
// neither saving a template nor editing overrides activates any remote resolver.
func (s *Store) SaveExitDNSPolicy(before, after ExitDNSPolicy) error {
	return s.changeExitDNS(before, after, "", nil, nil)
}

// ActivateExitDNS is the transaction's commit callback under LockNodeChange.
// previous is the receipt seen at preview (not an inferred list or disk data).
func (s *Store) ActivateExitDNS(id string, before, after ExitDNSPolicy, previous []string) error {
	if id == "" {
		return errExitDNS
	}
	return s.changeExitDNS(before, after, id, previous, after.Proposed(id))
}

// RollbackExitDNS takes the same arguments as ActivateExitDNS. Use only after
// an independently confirmed rollback of the node. Its old receipt may be
// different from before.Proposed(id) when the common template was pending.
func (s *Store) RollbackExitDNS(id string, before, after ExitDNSPolicy, previous []string) error {
	if id == "" || ValidateExitDNS(previous) != nil {
		return errExitDNS
	}
	return s.changeExitDNS(after, before, id, after.Proposed(id), previous)
}

func (s *Store) changeExitDNS(before, after ExitDNSPolicy, id string, previous, applied []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return errExitDNS
	}
	defer tx.Rollback()
	if err = writeExitDNS(tx, before, after, id, previous, applied); err != nil {
		return err
	}
	if tx.Commit() != nil {
		return errExitDNS
	}
	return nil
}

func writeExitDNS(tx *sql.Tx, before, after ExitDNSPolicy, id string, previous, applied []string) error {
	state, err := readExitDNS(tx)
	if err != nil {
		return err
	}
	if !state.policy.equal(before) {
		return ErrExitDNSConflict
	}
	if id != "" {
		r, ok := state.nodes[id]
		allowed := before
		allowed.Overrides = maps.Clone(before.Overrides)
		if allowed.Overrides == nil {
			allowed.Overrides = make(map[string][]string)
		}
		if v, ok := after.Overrides[id]; ok {
			allowed.Overrides[id] = v
		} else {
			delete(allowed.Overrides, id)
		}
		if !ok || !allowed.equal(after) || !slices.Equal(r.Applied, previous) {
			return ErrExitDNSConflict
		}
	}
	for node, servers := range after.Overrides {
		if _, ok := state.nodes[node]; !ok || node == "" || len(servers) == 0 {
			return errExitDNS
		}
		if err := ValidateExitDNS(servers); err != nil {
			return err
		}
	}
	for key, servers := range map[string][]string{exitDNSMaster: after.Master, exitDNSCommon: after.Common} {
		if err := ValidateExitDNS(servers); err != nil {
			return err
		}
		if key == exitDNSMaster && slices.Equal(before.Master, servers) || key == exitDNSCommon && slices.Equal(before.Common, servers) {
			continue
		}
		if key == exitDNSMaster {
			if pending, err := pendingExitDNS(tx, ""); err != nil || pending {
				return ErrExitDNSConflict
			}
		}
		if servers == nil {
			servers = []string{}
		}
		data, err := json.Marshal(servers)
		if err != nil {
			return errExitDNS
		}
		if _, err = tx.Exec(upsertSettingSQL, key, string(data)); err != nil {
			return errExitDNS
		}
	}
	for node, r := range state.nodes {
		if node != id && slices.Equal(r.Override, after.Overrides[node]) {
			continue
		}
		if pending, err := pendingExitDNS(tx, node); err != nil || pending {
			return ErrExitDNSConflict
		}
		r.Override = after.Overrides[node]
		if node == id {
			r.Applied = applied
		}
		state.nodes[node] = r
		data, err := json.Marshal(r)
		if err != nil {
			return errExitDNS
		}
		if _, err = tx.Exec(upsertSettingSQL, exitDNSNode+node, string(data)); err != nil {
			return errExitDNS
		}
	}
	// Verify the exact values, including receipts for nodes not being activated.
	verified, err := readExitDNS(tx)
	if err != nil || !verified.policy.equal(after) || !maps.EqualFunc(verified.nodes, state.nodes, func(a, b exitDNSReceipt) bool { return a.Identity == b.Identity && slices.Equal(a.Applied, b.Applied) }) {
		return errExitDNS
	}
	return nil
}

var ErrExitDNSConflict = errors.New("настройки DNS изменены; повторите предварительный просмотр")
