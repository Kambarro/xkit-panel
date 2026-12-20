package securityapi

import (
	"archive/zip"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

func TestReplaceCamoDirectoryRollsBackOnPostSwapFailure(t *testing.T) {
	parent := t.TempDir()
	db := filepath.Join(parent, "panel.db")
	t.Setenv("XKIT_DB", db)
	active := filepath.Join(parent, "camo-custom")
	staging := filepath.Join(parent, "camo-upload-staging")
	if err := os.MkdirAll(active, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(active, "index.html"), []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(staging, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, "index.html"), []byte("new"), 0644); err != nil {
		t.Fatal(err)
	}

	release, err := panelupdate.AcquireJob(db)
	if err != nil {
		t.Fatal(err)
	}
	failed := errors.New("nginx reload failed")
	synctest.Test(t, func(t *testing.T) {
		done := make(chan error, 1)
		go func() {
			done <- replaceCamoDirectory(staging, active, func() error {
				if unlock, e := panelupdate.AcquireJob(db); !errors.Is(e, syscall.EWOULDBLOCK) {
					if e == nil {
						unlock()
					}
					return errors.New("validation outside Recovery lock")
				}
				if data, e := os.ReadFile(filepath.Join(active, "index.html")); e != nil || string(data) != "new" {
					return errors.New("staging not installed")
				}
				return failed
			})
		}()
		synctest.Wait()
		if len(done) != 0 {
			release()
			t.Fatalf("swap ran during Recovery: %v", <-done)
		}
		if data, e := os.ReadFile(filepath.Join(active, "index.html")); e != nil || string(data) != "old" {
			t.Error("active site changed during Recovery")
		}
		if err := os.WriteFile(filepath.Join(active, "index.html"), []byte("recovered"), 0644); err != nil {
			t.Error(err)
		}
		release()
		if err := <-done; !errors.Is(err, failed) {
			t.Fatalf("expected post-swap error: %v", err)
		}
	})
	unlock, err := panelupdate.AcquireJob(db)
	if err != nil {
		t.Fatal("lock leaked after rollback", err)
	}
	defer unlock()
	got, readErr := os.ReadFile(filepath.Join(active, "index.html"))
	if readErr != nil || string(got) != "recovered" {
		t.Fatalf("old site not restored: content=%q err=%v", got, readErr)
	}
}

func TestReplaceCamoDirectoryCommitsOnSuccess(t *testing.T) {
	parent := t.TempDir()
	t.Setenv("XKIT_DB", filepath.Join(parent, "panel.db"))
	active := filepath.Join(parent, "camo-custom")
	staging := filepath.Join(parent, "camo-upload-staging")
	if err := os.MkdirAll(active, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(active, "index.html"), []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(staging, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staging, "index.html"), []byte("new"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := replaceCamoDirectory(staging, active, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(active, "index.html"))
	if err != nil || string(got) != "new" {
		t.Fatalf("new site not installed: content=%q err=%v", got, err)
	}
}

func TestSyncCamoNginxAtReturnsAndRollsBackOnValidationFailure(t *testing.T) {
	confPath := filepath.Join(t.TempDir(), "panel.conf")
	original := "server {\n  location / {\n    root /var/www/camo;\n  }\n}\n"
	if err := os.WriteFile(confPath, []byte(original), 0644); err != nil {
		t.Fatal(err)
	}
	calls := 0
	err := syncCamoNginxAt(confPath, "/var/www/camo-custom", func(args ...string) error {
		calls++
		return errors.New("nginx test failed")
	})
	if err == nil {
		t.Fatal("expected nginx validation error")
	}
	if calls != 1 {
		t.Fatalf("expected one validation call, got %d", calls)
	}
	got, readErr := os.ReadFile(confPath)
	if readErr != nil || string(got) != original {
		t.Fatalf("nginx config not rolled back: content=%q err=%v", got, readErr)
	}
}

func TestSyncCamoNginxAtChecksReloadAndWritesRoot(t *testing.T) {
	confPath := filepath.Join(t.TempDir(), "panel.conf")
	if err := os.WriteFile(confPath, []byte("location / {\n  root /var/www/camo;\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	var calls []string
	err := syncCamoNginxAt(confPath, "/var/www/camo-custom", func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[0] != "nginx -t" || calls[1] != "systemctl reload nginx" {
		t.Fatalf("unexpected command sequence: %v", calls)
	}
	got, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "root /var/www/camo-custom") {
		t.Fatalf("nginx root not updated: %s", got)
	}
	// regression: root-строка обязана заканчиваться ';' — иначе nginx падает
	// "invalid number of arguments in root" (замена fields[1] съедала ';').
	for _, line := range strings.Split(string(got), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "root ") && !strings.HasSuffix(trimmed, ";") {
			t.Fatalf("root directive lost trailing ';': %q", line)
		}
	}
}

func TestSyncCamoNginxAtRollsBackOnReloadFailure(t *testing.T) {
	confPath := filepath.Join(t.TempDir(), "panel.conf")
	original := "location / {\n  root /var/www/camo;\n}\n"
	if err := os.WriteFile(confPath, []byte(original), 0644); err != nil {
		t.Fatal(err)
	}
	calls := 0
	err := syncCamoNginxAt(confPath, "/var/www/camo-custom", func(args ...string) error {
		calls++
		if calls == 2 {
			return errors.New("reload failed")
		}
		return nil
	})
	if err == nil {
		t.Fatal("expected reload error")
	}
	if calls != 3 {
		t.Fatalf("expected test, failed reload, restored reload; got %d calls", calls)
	}
	got, readErr := os.ReadFile(confPath)
	if readErr != nil || string(got) != original {
		t.Fatalf("nginx config not restored after reload failure: %q err=%v", got, readErr)
	}
}

func TestExtractCamoArchiveRejectsZipSlip(t *testing.T) {
	parent := t.TempDir()
	zipPath := filepath.Join(parent, "bad.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	entry, err := zw.Create("../escape.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write([]byte("escape")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	root := filepath.Join(parent, "stage")
	if err := os.Mkdir(root, 0755); err != nil {
		t.Fatal(err)
	}
	if err := extractCamoArchive(zr.File, root); err == nil {
		t.Fatal("expected Zip Slip path to be rejected")
	}
	if _, err := os.Stat(filepath.Join(parent, "escape.txt")); !os.IsNotExist(err) {
		t.Fatalf("archive wrote outside stage: err=%v", err)
	}
}

// TestExtractCamoArchiveSetsRootMode0755 — regression: MkdirTemp создаёт root
// с 0700, nginx worker (user nginx) не traverse → 403 Forbidden. extract обязан
// ставить 0755 на корень сайта.
func TestExtractCamoArchiveSetsRootMode0755(t *testing.T) {
	parent := t.TempDir()
	zipPath := filepath.Join(parent, "site.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("index.html")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("<html></html>")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	// root как в реальном коде — через MkdirTemp (0700)
	root, err := os.MkdirTemp(parent, ".camo-upload-")
	if err != nil {
		t.Fatal(err)
	}
	if err := extractCamoArchive(zr.File, root); err != nil {
		t.Fatalf("extract: %v", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0755 {
		t.Fatalf("site root mode = %o, want 0755 (nginx worker must traverse)", info.Mode().Perm())
	}
}
