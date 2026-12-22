package store

import (
	"context"
	"database/sql"
	"errors"
)

var ErrIPControlDisabled = errors.New("контроль IP выключен в разделе «Клиенты»")

// IPControlSQL keeps existing limits active until the first explicit setting.
const IPControlSQL = `COALESCE((SELECT value='1' FROM settings WHERE key='bal_ip_control'),
    EXISTS(SELECT 1 FROM clients WHERE ip_limit>0))`

// SetClientIPLimitWithReceipt checks the switch and writes in the same SQLite transaction.
func (s *Store) SetClientIPLimitWithReceipt(ctx context.Context, email string, limit int) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var saved int
	err = tx.QueryRowContext(ctx, `UPDATE clients SET ip_limit=? WHERE email=? AND `+IPControlSQL+` RETURNING ip_limit`, limit, email).Scan(&saved)
	if errors.Is(err, sql.ErrNoRows) {
		var enabled bool
		if e := tx.QueryRowContext(ctx, `SELECT `+IPControlSQL).Scan(&enabled); e != nil {
			return 0, e
		}
		if !enabled {
			return 0, ErrIPControlDisabled
		}
	}
	if err != nil {
		return 0, err
	}
	// Clearing the last legacy limit must not turn off the global switch.
	if limit == 0 {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO settings(key,value) VALUES('bal_ip_control','1')`); err != nil {
			return 0, err
		}
	}
	// RETURNING precedes AFTER triggers; verify the target while we still own the write.
	var enabled bool
	if err := tx.QueryRowContext(ctx, `SELECT ip_limit, `+IPControlSQL+` FROM clients WHERE email=?`, email).Scan(&saved, &enabled); err != nil {
		return 0, err
	}
	if !enabled {
		return 0, ErrIPControlDisabled
	}
	if saved != limit {
		return 0, errors.New("IP limit not saved")
	}
	return saved, tx.Commit()
}

// IP-лимит per-client (P1 #11).
func (s *Store) SetClientIPLimit(email string, limit int) error {
	_, err := s.db.Exec(`UPDATE clients SET ip_limit=? WHERE email=?`, limit, email)
	return err
}

func (s *Store) ActiveClientIPLimit(ctx context.Context, email string) int {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT ip_limit FROM clients WHERE email=? AND enabled=1 AND ip_limit>0 AND `+IPControlSQL, email).Scan(&n); err != nil {
		return 0
	}
	return n
}

func (s *Store) ClientIPLimit(email string) int {
	var n int
	s.db.QueryRow(`SELECT ip_limit FROM clients WHERE email=?`, email).Scan(&n)
	return n
}
