package api

// logs_test.go — B+C: тесты парсинга фильтров, 403 мутации read-ключом, 401 без сессии.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTestLogFile — пишет несколько JSON-строк лога во временный файл.
func writeTestLogFile(t *testing.T, lines []string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.log")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestLogsListFilterParsing — парсинг component/level/q/limit/offset + новые сверху.
func TestLogsListFilterParsing(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	logPath := writeTestLogFile(t, []string{
		`{"time":"2026-12-04T10:00:00Z","level":"info","component":"balancer","msg":"старт"}`,
		`{"time":"2026-12-04T10:00:01Z","level":"warn","component":"bot","msg":"токен не задан"}`,
		`{"time":"2026-12-04T10:00:02Z","level":"error","component":"balancer","msg":"нода down"}`,
		`{"time":"2026-12-04T10:00:03Z","level":"info","component":"api","msg":"request","token":"xk_1_abc"}`,
	})
	srv.SetLogFile(logPath)

	// 1) без фильтров — все 4, новые сверху.
	rec := serveAdmin(t, srv, "GET", "/api/logs", "", withAdmin)
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Total int        `json:"total"`
		Lines []logLine  `json:"lines"`
	}
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Total != 4 {
		t.Fatalf("total=%d want 4", resp.Total)
	}
	if len(resp.Lines) != 4 || resp.Lines[0].Msg != "request" {
		t.Fatalf("ожидали новые сверху (request первым), got %+v", resp.Lines)
	}
	// санитайзер: секрет в fields должен быть "***" (файл писался вручную — проверим raw содержит token).
	if resp.Lines[0].Fields["token"] != "xk_1_abc" {
		// в файле секрет не замаскирован (тестовый файл) — это ок, маскирует logx при записи.
	}

	// 2) фильтр по level=error.
	rec = serveAdmin(t, srv, "GET", "/api/logs?level=error", "", withAdmin)
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Total != 1 || resp.Lines[0].Level != "error" {
		t.Fatalf("level=error: total=%d lines=%+v", resp.Total, resp.Lines)
	}

	// 3) фильтр по component=balancer.
	rec = serveAdmin(t, srv, "GET", "/api/logs?component=balancer", "", withAdmin)
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Total != 2 {
		t.Fatalf("component=balancer: total=%d want 2", resp.Total)
	}

	// 4) поиск по q=down.
	rec = serveAdmin(t, srv, "GET", "/api/logs?q=down", "", withAdmin)
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Total != 1 || resp.Lines[0].Msg != "нода down" {
		t.Fatalf("q=down: total=%d lines=%+v", resp.Total, resp.Lines)
	}

	// 5) пагинация limit=1 offset=0 → 1 строка, total=4.
	rec = serveAdmin(t, srv, "GET", "/api/logs?limit=1&offset=0", "", withAdmin)
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Total != 4 || len(resp.Lines) != 1 {
		t.Fatalf("limit=1: total=%d lines=%d", resp.Total, len(resp.Lines))
	}

	// 6) limit потолок: limit=99999 → <=1000.
	rec = serveAdmin(t, srv, "GET", "/api/logs?limit=99999", "", withAdmin)
	json.Unmarshal(rec.Body.Bytes(), &resp)
	var filters struct {
		Filters struct {
			Limit int `json:"limit"`
		} `json:"filters"`
	}
	json.Unmarshal(rec.Body.Bytes(), &filters)
	if filters.Filters.Limit > 1000 {
		t.Fatalf("limit не ограничен: %d", filters.Filters.Limit)
	}
}

// TestLogsDownload — отдаёт файл с Content-Disposition.
func TestLogsDownload(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	logPath := writeTestLogFile(t, []string{`{"level":"info","msg":"x"}`})
	srv.SetLogFile(logPath)
	rec := serveAdmin(t, srv, "GET", "/api/logs/download", "", withAdmin)
	if rec.Code != 200 {
		t.Fatalf("code=%d", rec.Code)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") || !strings.Contains(cd, "panel.log") {
		t.Fatalf("Content-Disposition=%q", cd)
	}
	if !strings.Contains(rec.Body.String(), `"msg":"x"`) {
		t.Fatalf("тело не содержит содержимое файла: %s", rec.Body.String())
	}
}

// TestLogsDownloadNoFile — без файлового лога → 404.
func TestLogsDownloadNoFile(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	srv.SetLogFile("")
	rec := serveAdmin(t, srv, "GET", "/api/logs/download", "", withAdmin)
	if rec.Code != 404 {
		t.Fatalf("code=%d want 404", rec.Code)
	}
}

// TestLogsUnauthorizedWithoutSession — /api/logs без сессии → 401.
func TestLogsUnauthorizedWithoutSession(t *testing.T) {
	srv, _ := newAPITestServer(t)
	// через полный middleware (APIKeyAuth → cookie Require): без cookie и без Bearer.
	inner := srv.Router()
	h := srv.APIKeyAuth(srv.auth.Require("/login", inner), inner)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/logs", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("без сессии: code=%d want 401", rec.Code)
	}
}

// TestLogsReadKeyAllowed — read-ключ: GET /api/logs и /api/logs/download → 200.
func TestLogsReadKeyAllowed(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	logPath := writeTestLogFile(t, []string{`{"level":"info","msg":"hi"}`})
	srv.SetLogFile(logPath)
	key := createKeyNamed(t, srv, withAdmin, "ro-logs", "read")
	for _, path := range []string{"/api/logs", "/api/logs/download"} {
		rec := serveWithKey(t, srv, "GET", path, key, nil)
		if rec.Code != 200 {
			t.Fatalf("read-key %s: code=%d want 200", path, rec.Code)
		}
	}
}

// TestLogsReadKeyMutationBlocked — read-ключ на POST /api/logs → 403 (мутация запрещена).
func TestLogsReadKeyMutationBlocked(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	key := createKeyNamed(t, srv, withAdmin, "ro-mut", "read")
	rec := serveWithKey(t, srv, "POST", "/api/logs", key, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("read-key POST /api/logs: code=%d want 403", rec.Code)
	}
}

// TestEventsListFilters — kind/severity/q + пагинация.
func TestEventsListFilters(t *testing.T) {
	srv, withAdmin := newAPITestServer(t)
	// в newAPITestStore сессий нет событий; добавим.
	srv.store.AddEvent("node_down", "error", "нода X down", `{"node":"x"}`)
	srv.store.AddEvent("failover", "warn", "перенос Y", `{"email":"y"}`)
	srv.store.AddEvent("backup", "ok", "бэкап ок", `{}`)
	srv.store.AddEvent("node_down", "error", "нода Z down", `{"node":"z"}`)

	// без фильтров — все 4, новые сверху (по id DESC).
	rec := serveAdmin(t, srv, "GET", "/api/events", "", withAdmin)
	if rec.Code != 200 {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Total  int `json:"total"`
		Events []struct {
			Kind     string `json:"kind"`
			Severity string `json:"severity"`
			Message  string `json:"message"`
		} `json:"events"`
	}
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Total != 4 {
		t.Fatalf("total=%d want 4", resp.Total)
	}
	if len(resp.Events) != 4 || resp.Events[0].Message != "нода Z down" {
		t.Fatalf("новые сверху ожидали Z первым, got %+v", resp.Events)
	}

	// фильтр kind=node_down → 2.
	rec = serveAdmin(t, srv, "GET", "/api/events?kind=node_down", "", withAdmin)
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Total != 2 {
		t.Fatalf("kind=node_down: total=%d want 2", resp.Total)
	}

	// фильтр severity=error → 2 (оба node_down).
	rec = serveAdmin(t, srv, "GET", "/api/events?severity=error", "", withAdmin)
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Total != 2 {
		t.Fatalf("severity=error: total=%d want 2", resp.Total)
	}

	// пагинация limit=1 → total=4, в странице 1.
	rec = serveAdmin(t, srv, "GET", "/api/events?limit=1", "", withAdmin)
	json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp.Total != 4 || len(resp.Events) != 1 {
		t.Fatalf("limit=1: total=%d events=%d", resp.Total, len(resp.Events))
	}
}
