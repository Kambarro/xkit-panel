package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
)

// Only hashes and public DNS lists belong in settings, never tunnel credentials.
type ExitDNSProof struct{ Op, Old, Candidate, Target, Fingerprint string }

type ExitDNSDecision struct {
	ExitDNSProof
	ID, Good                        string
	Previous, OldOverride, Proposed []string
	Override, Voted                 bool
}

var dnsOp = regexp.MustCompile(`^[A-Z2-7]{26,64}$`)
var dnsDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

func dnsHash(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }

func (d ExitDNSDecision) value() string { b, _ := json.Marshal(d); return string(b) }
func (d ExitDNSDecision) valid() bool {
	if !dnsOp.MatchString(d.Op) || !dnsDigest.MatchString(d.Old) || !dnsDigest.MatchString(d.Candidate) || !dnsDigest.MatchString(d.Target) || !dnsDigest.MatchString(d.Good) || ValidateExitDNS(d.Previous) != nil || ValidateExitDNS(d.OldOverride) != nil || ValidateExitDNS(d.Proposed) != nil {
		return false
	}
	if d.ID == "" {
		return !d.Override && len(d.OldOverride) == 0 && d.Fingerprint == "" && d.Good == dnsHash("")
	}
	return (!d.Override || len(d.Proposed) > 0) && len(d.Fingerprint) == 128 && dnsDigest.MatchString(d.Fingerprint[:64]) && dnsDigest.MatchString(d.Fingerprint[64:]) && d.Good != dnsHash("")
}

// Re-read the same endpoint, transport, MTU, generation and rollback image in
// each SQL transaction. A reused ID or a key rotation invalidates the vote.
func exitDNSFingerprint(db dnsQuery, id string) (string, error) {
	if id == "" {
		return "", nil
	}
	var metadata, good string
	err := db.QueryRow(`SELECT json_array(n.id,n.created_at,n.name,n.host,n.ssh_port,n.port,n.tunnel,n.tunnel_cfg,n.mtu,
 CASE WHEN n.mtu BETWEEN ? AND ? THEN NULL ELSE (SELECT value FROM settings WHERE key='mtu_default_node') END,
 (SELECT value FROM settings WHERE key='node_path_v1:'||n.id)),n.last_good_cfg
 FROM nodes n WHERE n.id=? AND n.enabled=1 AND n.health<>'provisioning'
 AND NOT EXISTS(SELECT 1 FROM awg_cascades WHERE node_id=n.id AND enabled=1)
 AND NOT EXISTS(SELECT 1 FROM settings WHERE key='site_migration_pending:'||n.id AND (value IS NULL OR value<>''))
 AND NOT EXISTS(SELECT 1 FROM nodes other WHERE other.id<>n.id AND lower(other.host)=lower(n.host))`, MTUMin, MTUMax, id).Scan(&metadata, &good)
	if err != nil {
		return "", errExitDNS
	}
	return dnsHash(metadata) + dnsHash(good), nil
}
func (s *Store) ExitDNSFingerprint(id string) (string, error) { return exitDNSFingerprint(s.db, id) }

func (s *Store) ReadExitDNSDecision(id string) (*ExitDNSDecision, error) {
	var d ExitDNSDecision
	var raw string
	if s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, exitDNSDecision+id).Scan(&raw) != nil || json.Unmarshal([]byte(raw), &d) != nil || d.ID != id || !d.valid() || d.value() != raw {
		return nil, errExitDNS
	}
	return &d, nil
}

func (d ExitDNSDecision) policy(before ExitDNSPolicy) ExitDNSPolicy {
	after := before
	if d.ID == "" {
		after.Master = d.Proposed
		return after
	}
	after.Overrides = maps.Clone(before.Overrides)
	if d.Override {
		if after.Overrides == nil {
			after.Overrides = make(map[string][]string)
		}
		after.Overrides[d.ID] = d.Proposed
	} else {
		delete(after.Overrides, d.ID)
	}
	return after
}

func (d ExitDNSDecision) matches(tx *sql.Tx, state exitDNSState) bool {
	fp, err := exitDNSFingerprint(tx, d.ID)
	if err != nil || fp != d.Fingerprint {
		return false
	}
	if d.ID == "" {
		return slices.Equal(state.policy.Master, d.Previous)
	}
	r, ok := state.nodes[d.ID]
	return ok && slices.Equal(r.Applied, d.Previous) && slices.Equal(r.Override, d.OldOverride)
}

func (d ExitDNSDecision) recorded(tx *sql.Tx) bool {
	var raw string
	return tx.QueryRow(`SELECT value FROM settings WHERE key=?`, exitDNSDecision+d.ID).Scan(&raw) == nil && raw == d.value()
}

// WAL with NORMAL/OFF may lose an acknowledged vote on power failure.
func (s *Store) beginDNSDecision() (*sql.Tx, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, errExitDNS
	}
	var sync int
	var journal string
	if tx.QueryRow(`PRAGMA synchronous`).Scan(&sync) != nil || sync < 2 || tx.QueryRow(`PRAGMA journal_mode`).Scan(&journal) != nil || journal != "wal" {
		tx.Rollback()
		return nil, errExitDNS
	}
	return tx, nil
}

// The worker cannot receive begin until this intent is durable.
func (s *Store) BeginExitDNS(id string, before, after ExitDNSPolicy, previous []string, proof ExitDNSProof, good string) (*ExitDNSDecision, error) {
	d := &ExitDNSDecision{ExitDNSProof: proof, ID: id, Previous: previous, OldOverride: before.Overrides[id], Proposed: after.Proposed(id), Good: dnsHash(good)}
	_, d.Override = after.Overrides[id]
	if !d.valid() || !d.policy(before).equal(after) {
		return nil, ErrExitDNSConflict
	}
	tx, err := s.beginDNSDecision()
	if err != nil {
		return nil, errExitDNS
	}
	defer tx.Rollback()
	state, err := readExitDNS(tx)
	if err != nil || !before.equal(state.policy) || !d.matches(tx, state) {
		return nil, ErrExitDNSConflict
	}
	if _, err = tx.Exec(`INSERT INTO settings(key,value) VALUES(?,?)`, exitDNSDecision+id, d.value()); err != nil || !d.recorded(tx) || tx.Commit() != nil {
		return nil, errExitDNS
	}
	return d, nil
}

// Exercise the actual publication (constraints, triggers and read-back) but
// persist only the vote. Never pin SQLite's sole connection over SSH.
func (s *Store) VoteExitDNS(d *ExitDNSDecision, before ExitDNSPolicy, good string) error {
	if d == nil || d.Voted || !d.valid() {
		return errExitDNS
	}
	tx, err := s.beginDNSDecision()
	if err != nil {
		return errExitDNS
	}
	defer tx.Rollback()
	next := *d
	next.Voted = true
	if _, err = tx.Exec(`UPDATE settings SET value=? WHERE key=? AND value=?`, next.value(), exitDNSDecision+d.ID, d.value()); err != nil || !next.recorded(tx) {
		return errExitDNS
	}
	if _, err = tx.Exec(`SAVEPOINT dns_vote`); err != nil {
		return errExitDNS
	}
	if err = next.resolve(tx, good, true, &before); err != nil {
		return err
	}
	if _, err = tx.Exec(`ROLLBACK TO dns_vote`); err != nil || !next.recorded(tx) || tx.Commit() != nil {
		return errExitDNS
	}
	*d = next
	return nil
}

func (s *Store) ResolveExitDNS(d *ExitDNSDecision, good string, publish bool) error {
	if d == nil || !d.valid() {
		return errExitDNS
	}
	tx, err := s.beginDNSDecision()
	if err != nil {
		return errExitDNS
	}
	defer tx.Rollback()
	if err = d.resolve(tx, good, publish, nil); err != nil {
		return err
	}
	if tx.Commit() != nil {
		return errExitDNS
	}
	return nil
}

func (d ExitDNSDecision) resolve(tx *sql.Tx, good string, publish bool, before *ExitDNSPolicy) error {
	state, err := readExitDNS(tx)
	if err != nil || !d.matches(tx, state) || before != nil && !before.equal(state.policy) {
		return ErrExitDNSConflict
	}
	res, err := tx.Exec(`DELETE FROM settings WHERE key=? AND value=?`, exitDNSDecision+d.ID, d.value())
	if err != nil {
		return errExitDNS
	}
	if n, e := res.RowsAffected(); e != nil || n != 1 {
		return ErrExitDNSConflict
	}
	want := d.Fingerprint
	if publish {
		if !d.Voted || dnsHash(good) != d.Good {
			return errExitDNS
		}
		if d.ID != "" {
			if _, err = tx.Exec(`UPDATE nodes SET last_good_cfg=? WHERE id=?`, good, d.ID); err != nil {
				return errExitDNS
			}
			want = want[:64] + d.Good
		}
		// The common template might have advanced since the vote. Only publish
		// the approved list, never the latest template or another target's data.
		if err = writeExitDNS(tx, state.policy, d.policy(state.policy), d.ID, d.Previous, d.Proposed); err != nil {
			return err
		}
	}
	if fp, e := exitDNSFingerprint(tx, d.ID); e != nil || fp != want {
		return ErrExitDNSConflict
	}
	if pending, e := pendingExitDNS(tx, d.ID); e != nil || pending {
		return errExitDNS
	}
	return nil
}
