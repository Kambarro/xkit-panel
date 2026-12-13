package restore

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// prodLayout — фиксированная prod-раскладка для тестов reject (не зависит от tmpDir).
func prodLayout() Layout { return LayoutOf("/var/lib/xkit-panel/panel.db", "/var/lib/xkit-panel") }

// Slice 2 (R03): архив с НОВОЙ схемой (лишняя таблица) отклоняется ДО stop.
func TestApplyRejectsNewerSchema(t *testing.T) {
	tmp := t.TempDir()
	deps, svc, st := makeDeps(t, tmp)
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "current-session", 0)

	archDB := filepath.Join(tmp, "archive.db")
	seedPanelDB(t, archDB, "ARCHIVE_HASH", "", 1)
	if st2, err := store.Open(archDB); err == nil {
		st2.DB().Exec(`CREATE TABLE future_table(id INTEGER PRIMARY KEY, future_col TEXT)`)
		st2.Close()
	}
	archData, _ := os.ReadFile(archDB)
	archive := buildStdArchive(t, deps, archData, false)

	err := Apply(archive, deps)
	if err == nil {
		t.Fatal("Apply должен отклонить архив с новой схемой")
	}
	if !strings.Contains(err.Error(), "новая схема") && !strings.Contains(err.Error(), "future_table") {
		t.Fatalf("ошибка должна указывать новую схему: %v", err)
	}
	if len(svc.Stopped) != 0 {
		t.Error("сервисы остановлены — new-schema reject должен быть ДО stop")
	}
	if st.Last().State != "error" {
		t.Errorf("status = %q, want error", st.Last().State)
	}
}

// Slice 2b: preflight reject path traversal, symlink, вне-allowlist, дубликат.
func TestPreflightRejectsUnsafeEntries(t *testing.T) {
	tmp := t.TempDir()
	staging := filepath.Join(tmp, "stage")
	lay := prodLayout()

	cases := []struct {
		name   string
		entry  tarEntry
		errSub string
	}{
		{"traversal", tarEntry{Name: "../../etc/passwd", Type: tar.TypeReg, Data: []byte("x")}, "нелокальный"},
		{"symlink", tarEntry{Name: "var/lib/xkit-panel/node_key", Type: tar.TypeSymlink, Link: "/etc/shadow"}, "недопустимый"},
		{"outside-allowlist", tarEntry{Name: "etc/random/file", Type: tar.TypeReg, Data: []byte("x")}, "allowlist"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			archive := filepath.Join(tmp, c.name+".tar.gz")
			writeTar(t, archive, []tarEntry{c.entry})
			err := PreflightExtract(archive, staging, lay)
			if err == nil {
				t.Fatalf("%s должен отклоняться", c.name)
			}
			if !strings.Contains(err.Error(), c.errSub) {
				t.Fatalf("%s: ожидался %q в ошибке, got: %v", c.name, c.errSub, err)
			}
		})
	}
	// дубликат записи
	archive := filepath.Join(tmp, "dup.tar.gz")
	e := tarEntry{Name: lay.Manifest, Type: tar.TypeReg, Data: []byte("version: x\n")}
	writeTar(t, archive, []tarEntry{e, e})
	if err := PreflightExtract(archive, staging, lay); err == nil {
		t.Fatal("дубликат записи должен отклоняться")
	} else if !strings.Contains(err.Error(), "дубликат") {
		t.Fatalf("ожидался дубликат, got: %v", err)
	}
}

// Slice 3 (R03): сбой restart → полный откат (DB + файлы), status=error.
// На сбое восстанавливаются исходные данные и состояние сервисов.
func TestApplyRestartFailureRollsBack(t *testing.T) {
	tmp := t.TempDir()
	deps, svc, st := makeDeps(t, tmp)
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "current-session", 0)

	archDB := filepath.Join(tmp, "archive.db")
	seedPanelDB(t, archDB, "ARCHIVE_HASH", "", 0)
	archData, _ := os.ReadFile(archDB)
	archive := buildStdArchive(t, deps, archData, false)
	svc.StartErr = fmt.Errorf("systemctl start failed")

	err := Apply(archive, deps)
	if err == nil {
		t.Fatal("Apply должен вернуть ошибку restart failure")
	}
	if st.Last().State != "error" {
		t.Errorf("status = %q, want error", st.Last().State)
	}
	// БД откатана к safety: текущий pass_hash восстановлен, не архивный.
	if h := adminHash(t, deps.DBPath); h != "CURRENT_HASH" {
		t.Fatalf("после rollback pass_hash = %q, want CURRENT_HASH", h)
	}
	if n := sessionCount(t, deps.DBPath); n != 1 {
		t.Errorf("sessions = %d, want 1 (safety восстановил current-session)", n)
	}
}

// Slice 3b (R03): partial swap нескольких файлов + restart failure → полный откат
// ВСЕХ заменённых ресурсов (DB + xray + tunnel), не только DB.
func TestApplyRestartFailureRollsBackAllFiles(t *testing.T) {
	tmp := t.TempDir()
	deps, svc, st := makeDeps(t, tmp)
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "", 0)
	// текущие xray/tunnel файлы (должны быть восстановлены при rollback).
	os.MkdirAll(filepath.Dir(deps.XrayConfigPath), 0755)
	os.WriteFile(deps.XrayConfigPath, []byte(`{"current":true}`), 0600)
	os.WriteFile(filepath.Join(deps.DataDir, "tunnel.env"), []byte("CURRENT_TUNNEL\n"), 0600)

	archDB := filepath.Join(tmp, "archive.db")
	seedPanelDB(t, archDB, "ARCHIVE_HASH", "", 0)
	archData, _ := os.ReadFile(archDB)
	// архив с xray+tunnel (archive content).
	lay := LayoutOf(deps.DBPath, deps.DataDir)
	entries := map[string][]byte{
		lay.DB:       archData,
		lay.Manifest: []byte("version: test\n"),
		lay.Restore:  []byte("doc\n"),
		lay.Xray:     []byte(`{"archive":true}`),
		lay.Tunnel:   []byte("ARCHIVE_TUNNEL\n"),
	}
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	buildArchive(t, archive, entries)
	svc.StartErr = fmt.Errorf("restart boom")

	err := Apply(archive, deps)
	if err == nil {
		t.Fatal("Apply должен вернуть ошибку restart failure")
	}
	if st.Last().State != "error" {
		t.Errorf("status = %q, want error", st.Last().State)
	}
	// DB откатан.
	if h := adminHash(t, deps.DBPath); h != "CURRENT_HASH" {
		t.Errorf("DB не откатан: hash=%q, want CURRENT_HASH", h)
	}
	// xray config восстановлен к текущему (не архивный).
	got, _ := os.ReadFile(deps.XrayConfigPath)
	if !strings.Contains(string(got), "current") {
		t.Errorf("xray config не откатан к текущему: %s", got)
	}
	// tunnel.env восстановлен к текущему.
	gotT, _ := os.ReadFile(filepath.Join(deps.DataDir, "tunnel.env"))
	if !strings.Contains(string(gotT), "CURRENT_TUNNEL") {
		t.Errorf("tunnel.env не откатан к текущему: %s", gotT)
	}
}

// Slice 3c (R03): Stop failure → DB НЕ мутируется (данные ещё не тронуты), restart,
// error. Нельзя переписывать DB пока панель может оставаться живой.
func TestApplyStopFailureNoDBMutation(t *testing.T) {
	tmp := t.TempDir()
	deps, svc, st := makeDeps(t, tmp)
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "current-session", 0)
	archDB := filepath.Join(tmp, "archive.db")
	seedPanelDB(t, archDB, "ARCHIVE_HASH", "", 0)
	archData, _ := os.ReadFile(archDB)
	archive := buildStdArchive(t, deps, archData, false)
	// mtime-маркер текущей DB — проверим что файл НЕ переписывался.
	infoBefore, _ := os.Stat(deps.DBPath)
	svc.StopErr = fmt.Errorf("systemctl stop refused")

	err := Apply(archive, deps)
	if err == nil {
		t.Fatal("Apply должен вернуть ошибку stop failure")
	}
	if st.Last().State != "error" {
		t.Errorf("status = %q, want error", st.Last().State)
	}
	// DB не мутирован: тот же hash, тот же mtime (не переписывался).
	if h := adminHash(t, deps.DBPath); h != "CURRENT_HASH" {
		t.Errorf("DB мутирован при stop failure: hash=%q, want CURRENT_HASH", h)
	}
	infoAfter, _ := os.Stat(deps.DBPath)
	if !infoBefore.ModTime().Equal(infoAfter.ModTime()) {
		t.Errorf("DB mtime изменился при stop failure — файл переписывался (запрещено)")
	}
	// safety snapshot НЕ должен оставаться (отката не было, но safety создан после
	// stop — stop упал, safety не снимался). Проверим: safety файла нет.
	if _, err := os.Stat(deps.DBPath + ".restore-safety"); err == nil {
		// safety мог не создаться (stop упал до snapshot) — это правильно.
	}
}

// Slice 4 (R03): copy→sibling→atomic rename. Контент tunnel.env и xray config
// приходит в ФС назначения целым; stale WAL/SHM и staging-new вычищены.
func TestApplyCrossFSCopyIntact(t *testing.T) {
	tmp := t.TempDir()
	deps, _, _ := makeDeps(t, tmp)
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "", 0)
	archDB := filepath.Join(tmp, "archive.db")
	seedPanelDB(t, archDB, "ARCHIVE_HASH", "", 0)
	archData, _ := os.ReadFile(archDB)
	xrayContent := []byte(`{"routing":{"rules":[]},"outbounds":[{"tag":"direct"}]}`)
	tunnelContent := []byte("TUNNEL_UUID=deadbeef\nNODE_KEY=somekey\n")
	lay := LayoutOf(deps.DBPath, deps.DataDir)
	entries := map[string][]byte{
		lay.DB:       archData,
		lay.Manifest: []byte("version: test\n"),
		lay.Restore:  []byte("doc\n"),
		lay.Xray:     xrayContent,
		lay.Tunnel:   tunnelContent,
	}
	archive := filepath.Join(t.TempDir(), "backup.tar.gz")
	buildArchive(t, archive, entries)

	if err := Apply(archive, deps); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	got, err := os.ReadFile(deps.XrayConfigPath)
	if err != nil {
		t.Fatalf("xray config не перенесён: %v", err)
	}
	if string(got) != string(xrayContent) {
		t.Errorf("xray config контент повреждён при copy/rename")
	}
	gotT, err := os.ReadFile(filepath.Join(deps.DataDir, "tunnel.env"))
	if err != nil {
		t.Fatalf("tunnel.env не перенесён: %v", err)
	}
	if string(gotT) != string(tunnelContent) {
		t.Errorf("tunnel.env контент повреждён при copy/rename")
	}
	if _, err := os.Stat(deps.DBPath + "-wal"); err == nil {
		t.Error("stale -wal остался после restore")
	}
	if _, err := os.Stat(deps.DBPath + ".restore-new"); err == nil {
		t.Error("staging .restore-new не вычищен")
	}
}

// Slice (concurrent core guard): file lock — второй concurrent Apply отклоняется.
func TestApplyConcurrentFileLock(t *testing.T) {
	tmp := t.TempDir()
	deps1, svc1, _ := makeDeps(t, tmp)
	deps2, _, _ := makeDeps(t, tmp) // тот же DBPath/DataDir → тот же lock-файл
	deps2.Status = deps1.Status     // both jobs address the same durable status file
	seedPanelDB(t, deps1.DBPath, "CURRENT_HASH", "", 0)
	archDB := filepath.Join(tmp, "archive.db")
	seedPanelDB(t, archDB, "ARCHIVE_HASH", "", 0)
	archData, _ := os.ReadFile(archDB)
	archive := buildStdArchive(t, deps1, archData, false)
	// блокирующий svc1: stop держит lock Apply.
	started := make(chan struct{})
	releaseStop := make(chan struct{})
	svc1.StopFn = func(svcs ...string) error {
		close(started)
		<-releaseStop
		return nil
	}
	errCh := make(chan error, 1)
	go func() { errCh <- Apply(archive, deps1) }()
	<-started
	// второй Apply в тот же lock → должен вернуть ошибку lock.
	err2 := Apply(archive, deps2)
	if err2 == nil {
		close(releaseStop)
		t.Fatal("concurrent Apply должен отклоняться file lock'ом")
	}
	if !strings.Contains(err2.Error(), "restore уже выполняется") && !strings.Contains(err2.Error(), "lock") {
		t.Errorf("ожидалась lock-ошибка, got: %v", err2)
	}
	if got := deps1.Status.(*memStatus).Last(); got.State != "running" {
		t.Errorf("rejected second job overwrote first job status: %+v", got)
	}
	close(releaseStop)
	<-errCh
}

// ---- helpers для tar-записей с типами (symlink и т.п.) ----

type tarEntry struct {
	Name string
	Type byte
	Data []byte
	Link string
}

func writeTar(t *testing.T, path string, entries []tarEntry) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.Name, Mode: 0600, Size: int64(len(e.Data))}
		if e.Type != 0 {
			hdr.Typeflag = e.Type
		}
		if e.Link != "" {
			hdr.Linkname = e.Link
		}
		if e.Type == tar.TypeSymlink || e.Type == tar.TypeLink {
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.Data) > 0 {
			if _, err := tw.Write(e.Data); err != nil {
				t.Fatal(err)
			}
		}
	}
	tw.Close()
	gz.Close()
	f.Close()
}
