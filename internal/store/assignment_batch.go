package store

import (
	"context"
	"fmt"
	"time"
)

// AssignmentChange carries the preconditions of a decision made before the live RPC.
type AssignmentChange struct {
	Assignment
	ClientCountry    string
	PreviousNode     string // empty if this country key did not exist
	FailedSource     string // nonempty if evacuation allowed an active session to move
	Lease            *AssignmentLease
	UnverifiedSource AssignmentPath
}

// SetAssignmentBatch commits every route decision or none, including on cancellation.
func (s *Store) SetAssignmentBatch(ctx context.Context, changes []AssignmentChange) error {
	if len(changes) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO assignments(email,country,node_id,rule_tag,status,failover_from) SELECT ?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM clients WHERE email=? AND enabled=1 AND country=?)
 AND EXISTS(SELECT 1 FROM nodes WHERE id=? AND enabled=1 AND health='alive' AND NOT (`+providerLimitSQL+`))
 AND COALESCE((SELECT node_id FROM assignments WHERE email=? AND country=?),'')=?
 AND (?='' OR EXISTS(SELECT 1 FROM nodes WHERE id=? AND (enabled=0 OR health IN ('down','unverified') OR (`+providerLimitSQL+`))))
 ON CONFLICT(email,country) DO UPDATE SET node_id=excluded.node_id,rule_tag=excluded.rule_tag,status=excluded.status,failover_from=excluded.failover_from,updated_at=strftime('%s','now')`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, a := range changes {
		source := a.FailedSource
		if a.UnverifiedSource != (AssignmentPath{}) {
			// The controller holds its evidence lock through commit. The
			// persisted status may still be alive until the next health tick.
			source = ""
		}
		res, err := stmt.ExecContext(ctx, a.Email, a.Country, a.NodeID, a.RuleTag, a.Status, a.FailoverFrom, a.Email, a.ClientCountry, a.NodeID, a.Email, a.Country, a.PreviousNode, source, source)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n != 1 {
			return fmt.Errorf("assignment %s: eligibility changed before commit", a.Email)
		}
	}
	paths, err := s.assignmentPaths(ctx, tx, "")
	if err != nil {
		return err
	}
	now := time.Now()
	for _, a := range changes {
		path, required := paths[a.NodeID]
		if required != (a.Lease != nil) || required && !a.Lease.Matches(path, now) || a.UnverifiedSource != (AssignmentPath{}) && paths[a.FailedSource] != a.UnverifiedSource {
			return fmt.Errorf("assignment %s: path lease changed before commit", a.Email)
		}
	}
	return tx.Commit()
}
