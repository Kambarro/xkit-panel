package sysinfo

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestStorageRoot(t *testing.T) {
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err != nil {
		t.Fatal(err)
	}
	u := MeasureStorage(context.Background(), "", "", "", "")
	if u.Total != int64(st.Blocks)*st.Bsize || u.Used+u.Reserved+u.Available != u.Total || u.Reserved != int64(st.Bfree-st.Bavail)*st.Bsize {
		t.Fatalf("root: %+v", u)
	}
	if used, total := RootDiskGB(); total != float64(u.Total)/1e9 || used <= 0 || used > total {
		t.Fatalf("dashboard: %v/%v", used, total)
	}
	b, err := json.Marshal(StorageUsage{})
	if err != nil || string(b) != `{"total":0,"used":0,"reserved":0,"available":0,"jobs":0,"temp":0,"binaries":0,"baseline":0,"backups":0,"database":0,"logs":0,"partial":false}` {
		t.Fatal(string(b), err)
	}
}

func TestStorageAllocated(t *testing.T) {
	root := t.TempDir()
	path := func(n string) string { return filepath.Join(root, n) }
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	file := func(n string) {
		check(os.MkdirAll(filepath.Dir(path(n)), 0700))
		check(os.WriteFile(path(n), []byte("x"), 0600))
	}
	for _, n := range strings.Fields(`panel.db panel.db-wal panel.db-shm panel.db.old update-jobs/id/data stable-baseline/bin backups/a panel panel.bak panel.prev panel.bak.123 other.bak panel.bakery tmp/xkit-panel-update-123/bin tmp/xkit-panel-update-9 tmp/xkit-panel-update-1x/bin tmp/xkit-panel-update-/bin outside/data`) {
		file(n)
	}
	check(os.Truncate(path("backups/a"), 1<<30))
	file("logs/panel.log")
	file("logs/panel.log.1710000000")
	file("logs/manual.log")
	check(os.Link(path("backups/a"), path("backups/b")))
	check(os.Link(path("panel.db"), path("backups/db")))
	check(os.Symlink(path("outside"), path("tmp/xkit-panel-update-45")))
	check(os.Symlink(path("outside"), path("update-jobs/link")))
	check(os.Symlink(root, path("alias")))
	bytes := func(names string) (sum int64) {
		for _, n := range strings.Fields(names) {
			var st syscall.Stat_t
			check(syscall.Stat(path(n), &st))
			sum += 512 * st.Blocks
		}
		return
	}
	u := MeasureStorage(t.Context(), path("panel.db"), path("backups"), path("panel"), path("tmp"))
	withoutLocal := MeasureStorage(t.Context(), "", "", "", "")
	if u.Logs-withoutLocal.Logs != bytes("logs/panel.log logs/panel.log.1710000000") {
		t.Fatal("panel log rotation not counted")
	}
	if u.Partial || u.Database != bytes("panel.db panel.db-wal panel.db-shm") || u.Jobs != bytes("update-jobs update-jobs/id update-jobs/id/data") || u.Backups != bytes("backups backups/a") || u.Temp != bytes("tmp/xkit-panel-update-123 tmp/xkit-panel-update-123/bin") || u.Binaries != bytes("panel.prev panel.bak panel.bak.123") || u.Baseline != bytes("stable-baseline stable-baseline/bin") {
		t.Fatalf("allocated: %+v", u)
	}
	if u := MeasureStorage(t.Context(), "", path("alias/outside"), "", ""); u.Backups != 0 {
		t.Fatal(u)
	}
}
func TestStorageLimits(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(root+strings.Repeat("/a", 64), 0700); err != nil {
		t.Fatal(err)
	}
	if !MeasureStorage(t.Context(), "", root, "", "").Partial {
		t.Fatal("depth")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if u := MeasureStorage(ctx, "", root, "", ""); !u.Partial || u.Backups != 0 {
		t.Fatal(u)
	}
}
func TestStorageLogBudget(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"xkit-install-le.log", "xkit-panel.log.1.gz", "syslog", "xkitten.log"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := storageScan{ctx: t.Context(), left: 4, seen: make(map[[2]uint64]bool)}
	s.tree(root, xkitLog)
	if len(s.seen) != 2 {
		t.Fatal(s.seen)
	}
	s.tree(root, nil)
	if !s.partial {
		t.Fatal("exhausted budget must be marked partial")
	}
}
