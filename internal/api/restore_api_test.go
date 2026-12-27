package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

// ---- helpers ----

// buildRestoreArchiveBytes — валидный tar.gz: panel DB + MANIFEST + RESTORE.
func buildRestoreArchiveBytes(t *testing.T, dbPath string, version, domain string) []byte {
	return buildRestoreFixture(t, dbPath, version, domain, true)
}
func buildRestoreFixture(t *testing.T, dbPath string, version, domain string, complete bool) []byte {
	t.Helper()
	dbData, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	add := func(name string, data []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	add("var/lib/xkit-panel/panel.db", dbData)
	if complete {
		add("var/lib/xkit-panel/tunnel.env", []byte("TUNNEL_UUID=test"))
		add("usr/local/etc/xray/config.json", []byte(`{"inbounds":[],"outbounds":[]}`))
	}
	add("MANIFEST.txt", []byte(fmt.Sprintf("XKIT Panel backup\nversion: %s\ndomain: %s\ncreated: 2026-12-01T00:00:00Z\n", version, domain)))
	add("RESTORE.txt", []byte("doc\n"))
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// postAnalyze — POST multipart /api/restore/analyze, возвращает статус+тело.
func postAnalyze(t *testing.T, srv *Server, archiveBytes []byte, filename string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("archive", filename)
	if err != nil {
		t.Fatal(err)
	}
	fw.Write(archiveBytes)
	mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/restore/analyze", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)
	var got map[string]any
	if rec.Body.Len() > 0 {
		json.Unmarshal(rec.Body.Bytes(), &got)
	}
	return rec, got
}

func postApply(t *testing.T, srv *Server, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/restore/apply", strings.NewReader(`{"archive_path":"`+token+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)
	return rec
}

func getStatus(t *testing.T, srv *Server) map[string]any {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/restore/status", nil)
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)
	var got map[string]any
	json.Unmarshal(rec.Body.Bytes(), &got)
	return got
}

// launchCall — зафиксированный запуск launcher (staged + unit).
type launchCall struct {
	staged string
	unit   string
}

// withFakeLauncher — подменяет restoreJobLauncher (1-arg seam сохранён); возвращает
// список запусков (staged + launchUnit, выставленный restoreApply). err управляет
// результатом запуска (для failure-тестов).
func withFakeLauncher(t *testing.T, err error) *[]launchCall {
	t.Helper()
	var calls []launchCall
	orig := restoreJobLauncher
	restoreJobLauncher = func(stagedArchive string) error {
		calls = append(calls, launchCall{staged: stagedArchive, unit: launchUnit})
		return err
	}
	t.Cleanup(func() { restoreJobLauncher = orig })
	return &calls
}

func makeArchiveDB(t *testing.T, adminHash string) string {
	t.Helper()
	dir := t.TempDir()
	db := filepath.Join(dir, "panel.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.DB().Exec(`INSERT INTO admins(username,pass_hash,must_change) VALUES('owner',?,0)`, adminHash)
	st.SetSetting("domain", "archive.example.com")
	return db
}

// ---- tests ----

// analyze: валидный архив → 200, has_db=true (честно), archive_path=token.
func TestRestoreAnalyzeValidArchiveReturnsToken(t *testing.T) {
	resetRestoreState()
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	archDB := makeArchiveDB(t, "ARCHIVE_HASH")
	ab := buildRestoreArchiveBytes(t, archDB, "1.0.0", "archive.example.com")
	rec, got := postAnalyze(t, srv, ab, "backup.tar.gz")
	if rec.Code != 200 {
		t.Fatalf("analyze status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if hasDB, _ := got["has_db"].(bool); !hasDB {
		t.Error("has_db = false, want true для валидного архива")
	}
	tok, _ := got["archive_path"].(string)
	if tok == "" || strings.Contains(tok, "/") {
		t.Errorf("archive_path = %q, want opaque token (без /)", tok)
	}
	if got["archive_name"] != "backup.tar.gz" {
		t.Errorf("archive_name = %v", got["archive_name"])
	}
}

// analyze: мусорный архив → ошибка, has_db НЕ true (R03).
func TestRestoreAnalyzeRejectsGarbageNoHasDB(t *testing.T) {
	resetRestoreState()
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	// tar.gz с мусорным panel.db (не SQLite).
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "var/lib/xkit-panel/panel.db", Mode: 0600, Size: 20})
	tw.Write([]byte("NOT A DATABASE!!!!"))
	tw.WriteHeader(&tar.Header{Name: "MANIFEST.txt", Mode: 0644, Size: 12})
	tw.Write([]byte("version: x\n"))
	tw.Close()
	gz.Close()
	rec, got := postAnalyze(t, srv, buf.Bytes(), "bad.tar.gz")
	if rec.Code == 200 {
		t.Fatal("musorный архив должен отклоняться (не 200)")
	}
	if hasDB, _ := got["has_db"].(bool); hasDB {
		t.Error("has_db = true на мусоре — недопустимо")
	}
}

// analyze: архив с новой схемой → ошибка (R03).
func TestRestoreAnalyzeRejectsNewerSchema(t *testing.T) {
	resetRestoreState()
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	dir := t.TempDir()
	db := filepath.Join(dir, "panel.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	st.DB().Exec(`CREATE TABLE future_schema_v2(id INTEGER PRIMARY KEY)`)
	st.Close()
	ab := buildRestoreArchiveBytes(t, db, "2.0.0", "x.test")
	rec, _ := postAnalyze(t, srv, ab, "newer.tar.gz")
	if rec.Code == 200 {
		t.Fatal("архив с новой схемой должен отклоняться")
	}
}

// apply: успешный запуск systemd-run → 200, status=running, launch вызван (R01).
func TestRestoreApplyLaunchCheckedBeforeHTTPOk(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	calls := withFakeLauncher(t, nil) // успех запуска
	archDB := makeArchiveDB(t, "ARCHIVE_HASH")
	ab := buildRestoreArchiveBytes(t, archDB, "1.0.0", "archive.example.com")
	_, got := postAnalyze(t, srv, ab, "backup.tar.gz")
	tok, _ := got["archive_path"].(string)
	rec := postApply(t, srv, tok)
	if rec.Code != 200 {
		t.Fatalf("apply status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if len(*calls) != 1 {
		t.Errorf("launch вызван %d раз, want 1", len(*calls))
	}
	st := getStatus(t, srv)
	if st["state"] != "running" {
		t.Errorf("status = %v, want running", st["state"])
	}
}

// apply: сбой запуска systemd-run → НЕ 200, status=error (нет ложного успеха, R01).
func TestRestoreApplyLaunchFailureNoFalseSuccess(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	withFakeLauncher(t, fmt.Errorf("systemd-run failed"))
	archDB := makeArchiveDB(t, "ARCHIVE_HASH")
	ab := buildRestoreArchiveBytes(t, archDB, "1.0.0", "archive.example.com")
	_, got := postAnalyze(t, srv, ab, "backup.tar.gz")
	tok, _ := got["archive_path"].(string)
	rec := postApply(t, srv, tok)
	if rec.Code == 200 {
		t.Fatal("apply должен вернуть НЕ 200 при сбое запуска (нет ложного успеха)")
	}
	st := getStatus(t, srv)
	if st["state"] != "error" {
		t.Errorf("status = %v, want error", st["state"])
	}
}

// apply: concurrent → 409 (R03).
func TestRestoreApplyConcurrentRejected(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	// блокирующий launcher: не возвращается до сигнала → имитация долгого job.
	proceed := make(chan struct{})
	orig := restoreJobLauncher
	restoreJobLauncher = func(stagedArchive string) error {
		<-proceed
		return nil
	}
	t.Cleanup(func() { restoreJobLauncher = orig; close(proceed) })
	archDB := makeArchiveDB(t, "ARCHIVE_HASH")
	ab := buildRestoreArchiveBytes(t, archDB, "1.0.0", "archive.example.com")
	_, got := postAnalyze(t, srv, ab, "backup.tar.gz")
	tok, _ := got["archive_path"].(string)
	// первый apply запускает job (блокирует в launcher)
	done := make(chan struct{})
	go func() {
		postApply(t, srv, tok)
		close(done)
	}()
	// ждём пока running станет true
	time.Sleep(50 * time.Millisecond)
	rec2 := postApply(t, srv, tok) // второй apply → должен 409
	if rec2.Code != 409 {
		t.Fatalf("concurrent apply status = %d, want 409; body=%s", rec2.Code, rec2.Body.String())
	}
	proceed <- struct{}{} // разблокировать первый
	<-done
}

// apply: истёкший/повторный token → 410 (R03).
func TestRestoreApplyExpiredTokenRejected(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	withFakeLauncher(t, nil)
	archDB := makeArchiveDB(t, "ARCHIVE_HASH")
	ab := buildRestoreArchiveBytes(t, archDB, "1.0.0", "archive.example.com")
	_, got := postAnalyze(t, srv, ab, "backup.tar.gz")
	tok, _ := got["archive_path"].(string)
	// имитируем истечение: постарим токен.
	pendingMu.Lock()
	if pa, ok := pending[tok]; ok {
		pa.created = time.Now().Add(-tokenTTL - time.Minute)
		pending[tok] = pa
	}
	pendingMu.Unlock()
	rec := postApply(t, srv, tok)
	if rec.Code != 410 {
		t.Fatalf("expired token status = %d, want 410; body=%s", rec.Code, rec.Body.String())
	}
}

// apply: неизвестный token (повторное использование уже сработавшего) → 410.
func TestRestoreApplyUnknownTokenRejected(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	withFakeLauncher(t, nil)
	rec := postApply(t, srv, "nonexistent-token")
	if rec.Code != 410 {
		t.Fatalf("unknown token status = %d, want 410; body=%s", rec.Code, rec.Body.String())
	}
}

// status: done → отображается; idle → нет файла.
func TestRestoreStatusDoneAndIdle(t *testing.T) {
	resetRestoreState()
	statusDir := t.TempDir()
	statusFilePath = filepath.Join(statusDir, "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	// нет файла → idle
	st := getStatus(t, srv)
	if st["state"] != "idle" {
		t.Errorf("нет status-файла: state = %v, want idle", st["state"])
	}
	// done → отображается
	os.WriteFile(statusFilePath, []byte(`{"state":"done","finished_at":"`+time.Now().UTC().Format(time.RFC3339)+`"}`), 0644)
	st = getStatus(t, srv)
	if st["state"] != "done" {
		t.Errorf("state = %v, want done", st["state"])
	}
	// error → отображается (не теряется)
	os.WriteFile(statusFilePath, []byte(`{"state":"error","message":"rollback","finished_at":"`+time.Now().UTC().Format(time.RFC3339)+`"}`), 0644)
	st = getStatus(t, srv)
	if st["state"] != "error" {
		t.Errorf("state = %v, want error (не должен теряться)", st["state"])
	}
}

// скрываем неиспользуемый импорт-предохранитель при рефакторинге.
var _ = io.EOF

// readiness args: restoreJobArgs содержит Type=exec (не simple), exec path,
// restore subcommand, staged-путь и --setenv=XKIT_RESTORE_UNIT (unit durable).
func TestRestoreJobArgsTypeExecReadiness(t *testing.T) {
	launchUnit = "xkit-restore-999"
	args := restoreJobArgs("/tmp/staged.tar.gz")
	joined := strings.Join(args, "\x00")
	must := []string{"--property=Type=exec", "--collect", "restore", "/tmp/staged.tar.gz", "--setenv=XKIT_RESTORE_UNIT=xkit-restore-999", "--unit=xkit-restore-999"}
	for _, m := range must {
		if !strings.Contains(joined, m) {
			t.Errorf("restoreJobArgs missing %q: %v", m, args)
		}
	}
	if strings.Contains(joined, "Type=simple") {
		t.Error("Type=simple не должен использоваться (raport успеха до exec)")
	}
}

// used token: после успешного launch token consumed → повторный apply 410.
func TestRestoreApplyUsedTokenRejected(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	withFakeLauncher(t, nil)
	archDB := makeArchiveDB(t, "ARCHIVE_HASH")
	ab := buildRestoreArchiveBytes(t, archDB, "1.0.0", "archive.example.com")
	_, got := postAnalyze(t, srv, ab, "backup.tar.gz")
	tok, _ := got["archive_path"].(string)
	// первый apply — успех (launch ok, token consumed).
	if rec := postApply(t, srv, tok); rec.Code != 200 {
		t.Fatalf("first apply = %d, want 200; %s", rec.Code, rec.Body.String())
	}
	// повторный apply тем же token → 410 (consumed).
	if rec := postApply(t, srv, tok); rec.Code != 410 {
		t.Fatalf("used token = %d, want 410; %s", rec.Code, rec.Body.String())
	}
}

// job failure retry: launch fails → 500, status=error; повторный apply тем же
// token (не consumed при failure) → success (stale running снят по status=error).
func TestRestoreApplyJobFailureAllowsRetry(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	archDB := makeArchiveDB(t, "ARCHIVE_HASH")
	ab := buildRestoreArchiveBytes(t, archDB, "1.0.0", "archive.example.com")
	_, got := postAnalyze(t, srv, ab, "backup.tar.gz")
	tok, _ := got["archive_path"].(string)
	// первый apply: launch fails.
	failLaunch := withFakeLauncher(t, fmt.Errorf("systemd-run boom"))
	if rec := postApply(t, srv, tok); rec.Code != 500 {
		t.Fatalf("failed launch apply = %d, want 500", rec.Code)
	}
	if st := getStatus(t, srv); st["state"] != "error" {
		t.Errorf("status = %v, want error after launch failure", st["state"])
	}
	if len(*failLaunch) != 1 {
		t.Errorf("launcher вызван %d раз, want 1", len(*failLaunch))
	}
	// retry тем же token: running снят (status=error) → launch success.
	withFakeLauncher(t, nil)
	if rec := postApply(t, srv, tok); rec.Code != 200 {
		t.Fatalf("retry apply = %d, want 200 (retry after error); %s", rec.Code, rec.Body.String())
	}
}

// status write failure → 5xx, launch НЕ вызван (нельзя запустить без возможности
// сообщить ход).
func TestRestoreApplyStatusWriteFailureNoLaunch(t *testing.T) {
	resetRestoreState()
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	// statusFilePath: parent — regular file → MkdirAll упадёт.
	tmp := t.TempDir()
	blocker := filepath.Join(tmp, "blocker")
	os.WriteFile(blocker, []byte("x"), 0600)
	statusFilePath = filepath.Join(blocker, "restore-status.json") // blocker — файл, не каталог
	calls := withFakeLauncher(t, nil)
	archDB := makeArchiveDB(t, "ARCHIVE_HASH")
	ab := buildRestoreArchiveBytes(t, archDB, "1.0.0", "archive.example.com")
	_, got := postAnalyze(t, srv, ab, "backup.tar.gz")
	tok, _ := got["archive_path"].(string)
	rec := postApply(t, srv, tok)
	if rec.Code != 500 {
		t.Fatalf("status write failure = %d, want 500; %s", rec.Code, rec.Body.String())
	}
	if len(*calls) != 0 {
		t.Errorf("launch вызван %d раз, want 0 (не запускать без status-write)", len(*calls))
	}
}

// capacity cap: при >= maxPending staged архивов analyze evict'ит oldest.
func TestRestoreAnalyzeCapacityEvictsOldest(t *testing.T) {
	resetRestoreState()
	statusFilePath = filepath.Join(t.TempDir(), "restore-status.json")
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "test.local")
	// заполнить pending до maxPending (синтетические staged-файлы).
	pendingMu.Lock()
	for i := 0; i < maxPending; i++ {
		tok := fmt.Sprintf("seed-%d", i)
		p := filepath.Join(t.TempDir(), tok+".tar.gz")
		os.WriteFile(p, []byte("x"), 0600)
		pending[tok] = pendingArchive{path: p, hash: "x", created: time.Now().Add(-time.Duration(i) * time.Minute)}
	}
	seedOldest := "seed-0"
	pendingMu.Unlock()
	// analyze нового архива → должен evict oldest (seed-0, самая старая).
	archDB := makeArchiveDB(t, "ARCHIVE_HASH")
	ab := buildRestoreArchiveBytes(t, archDB, "1.0.0", "archive.example.com")
	_, got := postAnalyze(t, srv, ab, "backup.tar.gz")
	if got["archive_path"] == nil {
		t.Fatal("analyze не вернул token")
	}
	pendingMu.Lock()
	_, oldestGone := pending[seedOldest]
	count := len(pending)
	pendingMu.Unlock()
	if !oldestGone {
		t.Error("oldest staged архив не evict'нут при capacity cap")
	}
	if count > maxPending {
		t.Errorf("pending count = %d, want <= %d", count, maxPending)
	}
}
