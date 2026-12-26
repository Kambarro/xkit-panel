package store

import (
	"database/sql"
	"os"
)

// The active bot uses the environment only when there is no stored setting.
// A previously confirmed destination must never follow a bot account change.
func BackupRecipient(q interface{ QueryRow(string, ...any) *sql.Row }) (string, string, error) {
	var admin, pinned string
	if err := q.QueryRow(`SELECT COALESCE((SELECT value FROM settings WHERE key='tg_admin'),?),COALESCE((SELECT value FROM settings WHERE key='backup_recipient'),'')`, os.Getenv("XKIT_TG_ADMIN")).Scan(&admin, &pinned); err != nil {
		return "", "", err
	}
	if admin == "0" {
		admin = ""
	}
	return admin, pinned, nil
}
func (s *Store) BackupRecipient() (string, bool) {
	admin, pinned, err := BackupRecipient(s.DB())
	return admin, err == nil && admin != "" && pinned == admin
}
