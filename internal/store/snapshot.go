package store

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
)

// SnapshotFile creates a consistent SQLite snapshot, including committed WAL
// entries. The old destination survives every failure before the atomic rename.
// Both scheduled backups and restore safety snapshots use this implementation.
func SnapshotFile(src, dst string) error {
	u := url.URL{Scheme: "file", Path: src}
	db, err := sql.Open("sqlite", u.String()+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	stage, err := os.CreateTemp(filepath.Dir(dst), ".xkit-snapshot-*")
	if err != nil {
		return fmt.Errorf("snapshot staging: %w", err)
	}
	name := stage.Name()
	defer os.Remove(name)
	if err := stage.Close(); err != nil {
		return err
	}
	// VACUUM INTO accepts an empty destination and supplies its own consistent
	// read transaction; no checkpoint/copy window exists.
	if _, err := db.Exec("VACUUM INTO ?", name); err != nil {
		return fmt.Errorf("vacuum into: %w", err)
	}
	f, err := os.OpenFile(name, os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err := os.Rename(name, dst); err != nil {
		return fmt.Errorf("snapshot rename: %w", err)
	}
	dir, err := os.Open(filepath.Dir(dst))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
