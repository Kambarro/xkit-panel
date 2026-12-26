package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestSSHApplyStatusRequiresExactCompletedJob(t *testing.T) {
	s := &Server{store: testStoreAPI(t)}
	const id = "ssh-status"
	forget := func() {
		applyJobsMu.Lock()
		delete(applyJobs, id)
		applyJobsMu.Unlock()
	}
	t.Cleanup(forget)
	setPort := func(port int) {
		t.Helper()
		if err := s.store.UpsertNode(store.Node{ID: id, Host: "node.example", SSHPort: port}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(job, status string, done bool, port int) {
		t.Helper()
		rec := httptest.NewRecorder()
		s.nodeApplyStatus(rec, httptest.NewRequest("GET", "/api/nodes/apply-status?id="+id+"&job_id="+job, nil))
		var got struct {
			ID, Kind, Status string
			Job              string `json:"job_id"`
			Done             bool
			Port             int `json:"ssh_port"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.ID != id || got.Status != status || got.Done != done || got.Port != port ||
			(status != "unknown" && (got.Job != job || got.Kind != "node_ssh")) {
			t.Errorf("job=%q want %s done=%v port=%d, got %s", job, status, done, port, rec.Body)
		}
	}
	setPort(22)
	release := make(chan struct{})
	first, ok := s.startApplyJob(id, "node_ssh", func() error { <-release; return errors.New("commit not confirmed") })
	if !ok || first == "" || first == id {
		t.Error("expected unique SSH job ID")
	}
	setPort(38888) // DB write precedes final SSH probe and commit.
	check(first, "pending", false, 0)
	check("wrong", "unknown", false, 0)
	close(release)
	pollApplyDone(t, id)
	check(first, "error", true, 0)
	second, ok := s.startApplyJob(id, "node_ssh", func() error { return nil })
	if !ok || first == second {
		t.Error("job ID reused")
	}
	pollApplyDone(t, id)
	setPort(39999)
	check(first, "unknown", false, 0)
	check(second, "applied", true, 38888)
	forget() // Panel restart: DB is still populated.
	check(second, "unknown", false, 0)
	check("", "unknown", false, 0)
	setPort(22)
	third, _ := s.startApplyJob(id, "node_ssh", func() error { return nil })
	pollApplyDone(t, id)
	check(third, "error", true, 0)
	other, _ := s.startApplyJob(id, "node_retunnel", func() error { return nil })
	pollApplyDone(t, id)
	if other != id {
		t.Error("legacy job ID changed")
	}
	check(other, "unknown", false, 0)
}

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
	var receipt struct {
		Job string `json:"job_id"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &receipt) != nil || receipt.Job == "" || receipt.Job == "node-mtu" {
		t.Fatalf("ответ не содержит уникального job_id: %s", body)
	}
	defer pollApplyDone(t, "node-mtu")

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
