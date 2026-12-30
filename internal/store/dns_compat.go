package store

import "context"

// DNSUpdateReady is a panel install admission check, not a substitute for
// recovery snapshot verification. An older binary cannot interpret an open vote.
func (s *Store) DNSUpdateReady(ctx context.Context) bool {
	var ready bool
	err := s.db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM nodes WHERE enabled=1 AND health=?)
 AND NOT EXISTS(SELECT 1 FROM settings WHERE key GLOB ?)`, HealthUnverified, exitDNSDecision+"*").Scan(&ready)
	return err == nil && ready
}
