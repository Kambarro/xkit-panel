package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestDiskHistoryMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	schema, err := migrationsFS.ReadFile("migrations/018_metrics.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(string(schema) + `INSERT INTO metric_samples(ts,net_rx) VALUES(1,42)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	for range 2 {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		var rx int
		if err = s.DB().QueryRow(`SELECT net_rx FROM metric_samples WHERE disk_used_gb IS NULL AND disk_total_gb IS NULL`).Scan(&rx); err != nil || rx != 42 {
			t.Fatalf("legacy metric: %d %v", rx, err)
		}
		s.Close()
	}
}
