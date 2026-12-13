package restore

import (
	"database/sql"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

 "github.com/kambarro/xkit-panel/internal/store"
)

func TestApplyRejectsArchiveAuthTriggerBeforeStop(t *testing.T) {
	deps, fake, _ := makeDeps(t, t.TempDir())
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "", 0)
	path := filepath.Join(t.TempDir(), "archive.db")
	seedPanelDB(t, path, "ARCHIVE_HASH", "", 0)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TRIGGER steal_auth AFTER UPDATE ON settings BEGIN UPDATE admins SET pass_hash='TRIGGER_HASH'; END`)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	err = Apply(buildStdArchive(t, deps, data, false), deps)
	if err == nil {
		t.Error("archive trigger was accepted and can overwrite preserved administrator credentials")
	}
	if len(fake.Stopped) != 0 {
		t.Error("untrusted executable SQLite schema was not rejected before stopping services")
	}
	if hash := adminHash(t, deps.DBPath); hash != "CURRENT_HASH" {
		t.Errorf("current credentials changed: %q", hash)
	}
}

func TestApplyAcceptsLegacySchemaAndPreservesClientIDs(t *testing.T) {
 deps, _, _ := makeDeps(t, t.TempDir())
 seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "current-session", 0)
 path := filepath.Join(t.TempDir(), "legacy.db")
 seedPanelDB(t, path, "ARCHIVE_HASH", "", 1)
 db, err := sql.Open("sqlite", path)
 if err != nil { t.Fatal(err) }
 if _, err := db.Exec(`ALTER TABLE admins DROP COLUMN must_change; DROP TABLE sessions`); err != nil { t.Fatal(err) }
 db.Close()
 data, err := os.ReadFile(path)
 if err != nil { t.Fatal(err) }
 if err := Apply(buildStdArchive(t, deps, data, false), deps); err != nil { t.Fatalf("compatible older archive was rejected: %v", err) }
 st, err := store.Open(deps.DBPath)
 if err != nil { t.Fatal(err) }
 defer st.Close()
 client, err := st.GetClient("clienta@archive.test")
 if err != nil || client == nil { t.Fatalf("archive client lost: %v", err) }
 if client.UUID != "uuid-clienta@archive.test" || client.SubID != "sub-clienta@archive.test" { t.Fatalf("client links changed: %+v", client) }
 if hash := adminHash(t, deps.DBPath); hash != "CURRENT_HASH" { t.Errorf("current credentials lost: %s", hash) }
 if n := sessionCount(t, deps.DBPath); n != 0 { t.Errorf("sessions imported: %d", n) }
}

func TestValidateArchiveRejectsMissingPrimaryKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "archive.db")
	seedPanelDB(t, path, "ARCHIVE_HASH", "", 0)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	var schema string
	if err := db.QueryRow(`SELECT sql FROM sqlite_master WHERE name='clients'`).Scan(&schema); err != nil {
		t.Fatal(err)
	}
	schema = regexp.MustCompile(`(?i)PRIMARY\s+KEY`).ReplaceAllString(schema, "")
	if _, err := db.Exec("DROP TABLE clients;" + schema); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := validateArchiveDB(path); err == nil {
		t.Fatal("column names/types alone accepted a DB that cannot perform ON CONFLICT(email) updates")
	}
}

func TestValidateArchiveRejectsMissingBaseColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "malformed.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`CREATE TABLE settings(value TEXT); CREATE TABLE admins(username TEXT); CREATE TABLE clients(email TEXT); CREATE TABLE nodes(id TEXT)`)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := validateArchiveDB(path); err == nil {
		t.Fatal("has_db would be true for four unrelated tables without panel credentials, UUIDs or settings keys")
	}
}

func TestPreflightRejectsCorruptGzipChecksum(t *testing.T) {
	deps, _, _ := makeDeps(t, t.TempDir())
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "", 0)
	db, err := os.ReadFile(deps.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	archive := buildStdArchive(t, deps, db, false)
	data, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-8] ^= 0xff // CRC32 footer, after the valid tar terminator
	if err := os.WriteFile(archive, data, 0600); err != nil {
		t.Fatal(err)
	}
	err = PreflightExtract(archive, filepath.Join(t.TempDir(), "stage"), LayoutOf(deps.DBPath, deps.DataDir))
	if err == nil {
		t.Fatal("tar terminator hid a corrupt gzip checksum")
	}
	if !strings.Contains(err.Error(), "checksum") {
		t.Errorf("unexpected failure instead of checksum validation: %v", err)
	}
}
