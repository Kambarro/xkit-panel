package api

// Асинхронное применение MTU/транспорта ноды (задача 1.2.4 #1).
//
// ПРОБЛЕМА: setNodeMTU/changeNodeTransport применяют конфиг на ОБА конца
// (нода inbound + мастер outbound + проверка readback) — это 60–90с SSH/gRPC.
// HTTP-клиент отваливается по таймауту (curl http=000), хотя операция завершается.
//
// РЕШЕНИЕ: HTTP-хендлеры возвращают 202 + job_id, применение идёт в горутине,
// UI поллит GET /api/nodes/apply-status?id= до готовности и показывает «применяю…».
//
// ВАЖНО: синхронный путь для ВНУТРЕННИХ вызовов сохранён — applyTransport и
// reapplyNodeTunnel остаются блокирующими (их зовут survey/provision/авто-синхронизация
// и обязаны дождаться результата). Асинхронна только обёртка HTTP-хендлера.

import (
	"fmt"
	"net/http"
	"sync"
)

// applyJob — состояние фоновой операции применения MTU/транспорта ноды.
// Один job на ноду (повторный запуск → 409). Хранится в памяти; после рестарта
// панели UI получит status=applied (нет активного job) — операция к тому моменту
// уже завершена или не запускалась, ложных «pending» не будет.
type applyJob struct {
	mu      sync.Mutex
	nodeID  string
	kind    string // "mtu" | "transport"
	running bool
	done    bool
	failed  bool
	err     string
	// result — итоговое значение для UI (mtu:int или transport:string).
	mtu       int
	transport string
}

var (
	applyJobsMu sync.Mutex
	applyJobs   = map[string]*applyJob{} // nodeID → активный/последний job
)

// applyJobStatus — snapshot состояний job для ответа UI.
func applyJobStatus(nodeID string) (status, errMsg string, mtu int, transport string) {
	applyJobsMu.Lock()
	j := applyJobs[nodeID]
	applyJobsMu.Unlock()
	if j == nil {
		return "applied", "", 0, "" // нет активного job → операция не идёт (завершена или не запускалась)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	switch {
	case j.running:
		return "pending", "", 0, ""
	case j.failed:
		return "error", j.err, 0, ""
	default:
		return "applied", "", j.mtu, j.transport
	}
}

// startApplyJob — зарегистрировать и запустить горутину применения.
// Возвращает (jobID, true) если запущено; (("", false) если уже идёт — caller отдаёт 409).
func (s *Server) startApplyJob(nodeID, kind string, run func() error) (string, bool) {
	applyJobsMu.Lock()
	if j := applyJobs[nodeID]; j != nil {
		j.mu.Lock()
		running := j.running
		j.mu.Unlock()
		if running {
			applyJobsMu.Unlock()
			return "", false
		}
	}
	j := &applyJob{nodeID: nodeID, kind: kind, running: true}
	applyJobs[nodeID] = j
	applyJobsMu.Unlock()
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				j.mu.Lock()
				j.failed = true
				j.err = fmt.Sprintf("panic: %v", rec)
				j.running = false
				j.done = true
				j.mu.Unlock()
				s.store.AddEvent(kind, "error", fmt.Sprintf("нода %s: apply panic: %v", nodeID, rec), fmt.Sprintf(`{"node":%q}`, nodeID))
			}
		}()
		err := run()
		j.mu.Lock()
		j.running = false
		j.done = true
		if err != nil {
			j.failed = true
			j.err = err.Error()
		}
		j.mu.Unlock()
	}()
	return nodeID, true
}

// GET /api/nodes/apply-status?id= — прогресс фоновой операции применения MTU/транспорта.
// {status: "pending"|"applied"|"error", error?, mtu?, transport?}
func (s *Server) nodeApplyStatus(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	status, errMsg, mtu, transport := applyJobStatus(id)
	resp := map[string]any{"id": id, "status": status}
	if errMsg != "" {
		resp["error"] = errMsg
	}
	if mtu > 0 {
		resp["mtu"] = mtu
	}
	if transport != "" {
		resp["transport"] = transport
	}
	writeJSON(w, resp)
}
