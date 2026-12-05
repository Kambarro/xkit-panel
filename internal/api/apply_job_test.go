package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestSetNodeMTUReturnsAcceptedAsync — POST /api/nodes/mtu отдаёт 202 + status=pending,
// применение идёт в горутине (задача 1.2.4 #1). Внутренний путь (reapplyNodeTunnel)
// остаётся блокирующим — это проверяет TestApplyTransportRejectsNodeMTUMismatch.
func TestSetNodeMTUReturnsAcceptedAsync(t *testing.T) {
	srv, st, _ := setupMTUApplyTest(t, 1340)
	// сбросим возможный остаток job от предыдущих тестов
	applyJobsMu.Lock()
	delete(applyJobs, "node-mtu")
	applyJobsMu.Unlock()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/mtu", strings.NewReader(`{"id":"node-mtu","mtu":1340}`))
	srv.setNodeMTU(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("code=%d body=%s, want 202 Accepted (async apply)", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"status":"pending"`) {
		t.Fatalf("ответ не содержит status=pending: %s", body)
	}
	if !strings.Contains(body, `"job_id":"node-mtu"`) {
		t.Fatalf("ответ не содержит job_id: %s", body)
	}

	// polling-эндпоинт: сразу после старта — pending (горутина могла не успеть)
	stRec := httptest.NewRecorder()
	srv.nodeApplyStatus(stRec, httptest.NewRequest(http.MethodGet, "/api/nodes/apply-status?id=node-mtu", nil))
	if stRec.Code != http.StatusOK {
		t.Fatalf("status code=%d", stRec.Code)
	}
	// статус либо pending, либо applied (горутина могла завершиться на stub'ах быстро)
	stBody := stRec.Body.String()
	if !strings.Contains(stBody, `"status":"pending"`) && !strings.Contains(stBody, `"status":"applied"`) {
		t.Fatalf("неожиданный статус: %s", stBody)
	}
	// st должен остаться живым (оптимистичная запись не сломала БД)
	var mtuCheck int
	if err := st.DB().QueryRow(`SELECT mtu FROM nodes WHERE id='node-mtu'`).Scan(&mtuCheck); err != nil {
		t.Fatalf("store: %v", err)
	}
}

// TestSetNodeMTUConflictOnSecondLaunch — повторный запуск пока первый идёт → 409.
func TestSetNodeMTUConflictOnSecondLaunch(t *testing.T) {
	_, _, _ = setupMTUApplyTest(t, 1340)
	applyJobsMu.Lock()
	delete(applyJobs, "node-mtu")
	// эмулируем активный job
	applyJobs["node-mtu"] = &applyJob{nodeID: "node-mtu", kind: "mtu", running: true}
	applyJobsMu.Unlock()
	t.Cleanup(func() {
		applyJobsMu.Lock()
		delete(applyJobs, "node-mtu")
		applyJobsMu.Unlock()
	})

	srv, _, _ := setupMTUApplyTest(t, 1340)
	// снова выставим активный job (setupMTUApplyTest создал новый store, но map общий)
	applyJobsMu.Lock()
	delete(applyJobs, "node-mtu")
	applyJobs["node-mtu"] = &applyJob{nodeID: "node-mtu", kind: "mtu", running: true}
	applyJobsMu.Unlock()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/mtu", strings.NewReader(`{"id":"node-mtu","mtu":1340}`))
	srv.setNodeMTU(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("code=%d, want 409 Conflict (apply already running)", rec.Code)
	}
}

// TestApplyStatusNoJobReturnsApplied — нет активного job → applied (не pending),
// чтобы UI не завис на «применяю…» после рестарта панели.
func TestApplyStatusNoJobReturnsApplied(t *testing.T) {
	applyJobsMu.Lock()
	delete(applyJobs, "node-none")
	applyJobsMu.Unlock()
	srv, _, _ := setupMTUApplyTest(t, 1340)
	rec := httptest.NewRecorder()
	srv.nodeApplyStatus(rec, httptest.NewRequest(http.MethodGet, "/api/nodes/apply-status?id=node-none", nil))
	if !strings.Contains(rec.Body.String(), `"status":"applied"`) {
		t.Fatalf("нет job → должно быть applied, got: %s", rec.Body.String())
	}
}
