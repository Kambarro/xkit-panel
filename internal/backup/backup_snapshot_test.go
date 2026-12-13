package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Slice 6 (Req4): консистентный SQLite snapshot через VACUUM INTO (атомарный,
// без checkpoint+unlocked-copy гонки). Backup DB проходит integrity_check и
// содержит свежие данные, записанные до бэкапа.
func TestBackupSnapshotConsistentViaVacuumInto(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "panel.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// свежие данные прямо перед бэкапом (без ручного checkpoint — snapshot обязан
	// захватить их атомарно через VACUUM INTO, не через os.ReadFile .db).
	st.UpsertClient(store.Client{Email: "snap@test.ru", UUID: "uuid-snap", SubID: "sub-snap", Enabled: true})

	m := NewManager(st, filepath.Join(dir, "backups"), dbPath)
	path, err := m.Create(context.Background())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// извлечь panel.db из архива
	snapDB := extractDBFromArchive(t, path, filepath.Join(dir, "snap.db"))
	// integrity_check — консистентный snapshot.
	sdb, err := sql.Open("sqlite", "file:"+snapDB+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer sdb.Close()
	var integrity string
	if err := sdb.QueryRow("PRAGMA integrity_check").Scan(&integrity); err != nil {
		t.Fatalf("integrity_check: %v", err)
	}
	if integrity != "ok" {
		t.Fatalf("backup DB integrity_check = %q, want ok", integrity)
	}
	// свежие данные в snapshot (VACUUM INTO захватил WAL, не ос­тавил мусор).
	var n int
	sdb.QueryRow(`SELECT COUNT(*) FROM clients WHERE email='snap@test.ru'`).Scan(&n)
	if n != 1 {
		t.Errorf("snapshot не содержит свежего клиента (VACUUM INTO должен захватить WAL): n=%d", n)
	}
}

// extractDBFromArchive — достаёт panel.db из tar.gz в dest.
func extractDBFromArchive(t *testing.T, archive, dest string) string {
	t.Helper()
	f, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			t.Fatal("panel.db не найден в архиве")
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasSuffix(h.Name, "panel.db") {
			out, err := os.Create(dest)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.Copy(out, tr); err != nil {
				t.Fatal(err)
			}
			out.Close()
			return dest
		}
	}
}
