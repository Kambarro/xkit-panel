package store

import (
	"context"
	"errors"
	"fmt"
)

var ErrNodeDisappeared = errors.New("delete node: node disappeared before commit")

// DeleteNodeRows removes the node and its FK dependents atomically with cache invalidation.
func (s *Store) DeleteNodeRows(ctx context.Context, id string) error {
	s.uptime.Lock()
	defer s.uptime.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin node delete: %w", err)
	}
	defer tx.Rollback()
	// An open decision is the only durable way to reconcile a remote write.
	if pending, err := pendingExitDNS(tx, id); err != nil || pending {
		return ErrExitDNSConflict
	}
	for _, cleanup := range []struct{ query, arg string }{
		{`DELETE FROM node_samples WHERE node_id=?`, id},
		{`DELETE FROM node_notifications WHERE node_key=?`, "node:" + id},
		{`DELETE FROM awg_cascades WHERE node_id=?`, id},
		{`DELETE FROM settings WHERE key=?`, "node_warning_pct:" + id},
		{`DELETE FROM settings WHERE key=?`, "node_budget_pending:" + id},
		{`DELETE FROM settings WHERE key=?`, exitDNSNode + id},
		{`DELETE FROM settings WHERE key=?`, exitDNSAWG + id},
	} {
		if _, err := tx.ExecContext(ctx, cleanup.query, cleanup.arg); err != nil {
			return fmt.Errorf("cleanup node: %w", err)
		}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM nodes WHERE id=?`, id)
	if err != nil {
		return fmt.Errorf("delete node: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("delete node: %w", err)
	}
	if n == 0 {
		return ErrNodeDisappeared
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit node delete: %w", err)
	}
	delete(s.uptime.nodes, id)
	return nil
}
