package store

import "context"

// LockClientAccess orders live Xray changes with renewals without holding SQLite
// across network calls. Entries exist only for active changes on this Store.
func (s *Store) LockClientAccess(ctx context.Context, email string) (func(), error) {
	for {
		s.accessMu.Lock()
		if err := ctx.Err(); err != nil {
			s.accessMu.Unlock()
			return nil, err
		}
		busy := s.accessBusy[email]
		if busy == nil {
			if s.accessBusy == nil {
				s.accessBusy = make(map[string]chan struct{})
			}
			busy = make(chan struct{})
			s.accessBusy[email] = busy
			s.accessMu.Unlock()
			return func() {
				s.accessMu.Lock()
				delete(s.accessBusy, email)
				close(busy)
				s.accessMu.Unlock()
			}, nil
		}
		s.accessMu.Unlock()
		select {
		case <-busy:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// QuotaSample reads fresh, non-destructive counters; false means neither direction is usable as a baseline.
type QuotaSample func(email string) (up, down int64, ok bool)

// HasQuotaPeriod distinguishes a renewal cursor from legacy absolute accounting
// on the pre-RPC snapshot returned by EnabledClients.
func (c Client) HasQuotaPeriod() bool { return c.quotaGeneration != 0 }

func (s *Store) RenewClientQuota(email string, expiry, quota int64, sample QuotaSample) error {
	return s.resetPeriod(email, sample, `UPDATE clients SET expiry=?, quota_bytes=?, used_bytes=0, enabled=1, updated_at=unixepoch() WHERE email=?`, expiry, quota, email)
}

// ResetClientUsage begins a fresh accounting period without renewing access.
func (s *Store) ResetClientUsage(email string, sample QuotaSample) error {
	return s.resetPeriod(email, sample, `UPDATE clients SET used_bytes=0, updated_at=unixepoch() WHERE email=?`, email)
}

func (s *Store) resetPeriod(email string, sample QuotaSample, update string, args ...any) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(update, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrRenewalChanged
	}
	var gen int64
	err = tx.QueryRow(`INSERT INTO quota_period(email,generation) VALUES(?,random()) ON CONFLICT(email) DO UPDATE SET generation=excluded.generation,up=NULL,down=NULL RETURNING generation`, email).Scan(&gen)
	if err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	// Do not hold SQLite across RPC. A newer reset or complete poll wins.
	if sample != nil {
		if up, down, ok := sample(email); ok {
			s.execLogged(`UPDATE quota_period SET up=?,down=?,generation=random() WHERE email=? AND generation=? AND up IS NULL`, up, down, email, gen)
		}
	}
	return nil // Renewal already committed; a failed cursor write leaves durable pending.
}
