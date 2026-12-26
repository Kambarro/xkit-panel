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

// Один job на ноду (повторный запуск → 409). После рестарта отсутствие job
// означает «не занято», но не подтверждает результат конкретной операции.
type applyJob struct {
	mu      sync.Mutex
	nodeID  string
	kind    string
	jobID   string
	running bool
	done    bool
	failed  bool
	err     string
	// result — итоговое значение для UI (mtu:int или transport:string).
	mtu       int
	transport string
	sshPort   int
	port      int
}

var (
	applyJobsMu sync.Mutex
	applyJobs   = map[string]*applyJob{} // nodeID → активный/последний job
	// Guard admission under applyJobsMu without hiding the previous receipt
	// or making the health controller treat a survey as a changing route.
	surveyReserved = map[string]bool{}
)

func lookupApplyJob(nodeID string) *applyJob {
	applyJobsMu.Lock()
	defer applyJobsMu.Unlock()
	return applyJobs[nodeID]
}

// applyJobStatus — snapshot состояний job для ответа UI.
func applyJobStatus(nodeID string) (status, errMsg string, mtu int, transport string) {
	j := lookupApplyJob(nodeID)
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
	if surveyReserved[nodeID] {
		applyJobsMu.Unlock()
		return "", false
	}
	if j := applyJobs[nodeID]; j != nil {
		j.mu.Lock()
		running := j.running
		j.mu.Unlock()
		if running {
			applyJobsMu.Unlock()
			return "", false
		}
	}
	j := &applyJob{nodeID: nodeID, jobID: nodeID, kind: kind, running: true}
	if confirmedApply(kind) {
		j.jobID = newUUID()
	}
	applyJobs[nodeID] = j
	applyJobsMu.Unlock()
	// Even a quick change and rollback between ticks starts a new evidence window.
	if s.ctrl != nil && (kind == "node_path" || kind == "transport" || kind == "mtu" || kind == "node_retunnel") {
		s.ctrl.InvalidateProbe(nodeID)
	}
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				j.mu.Lock()
				j.failed = true
				j.err = "операция прервана, проверьте состояние ноды"
				j.running = false
				j.done = true
				j.mu.Unlock()
				s.store.AddEvent(kind, "error", fmt.Sprintf("нода %s: операция прервана", nodeID), fmt.Sprintf(`{"node":%q}`, nodeID))
			}
		}()
		err := run()
		var resultPort int
		var transport string
		if err == nil && kind == "transport" {
			if n := s.getNode(nodeID); n != nil && n.Port > 0 && n.Port <= 65535 && n.Tunnel != "" {
				resultPort, transport = n.Port, n.Tunnel
			} else {
				err = fmt.Errorf("изменение туннеля не подтверждено")
			}
		}
		var port int
		if err == nil && kind == "node_ssh" {
			port, err = s.completedSSHPort(nodeID)
		}
		j.mu.Lock()
		j.sshPort = port
		if kind == "transport" && err == nil {
			if j.transport != "" && (j.transport != transport || j.port != 0 && j.port != resultPort) {
				err = fmt.Errorf("параметры туннеля изменились")
			} else {
				j.port, j.transport = resultPort, transport
			}
		}
		j.running = false
		j.done = true
		if err != nil {
			j.failed = true
			j.err = err.Error()
		}
		j.mu.Unlock()
	}()
	return j.jobID, true
}

// GET /api/nodes/apply-status?id= — прогресс фоновой операции применения MTU/транспорта.
// {status: "pending"|"applied"|"error", error?, mtu?, transport?}
func (s *Server) nodeApplyStatus(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id := q.Get("id")
	if id == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	if q.Has("job_id") {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, migrationJobStatus(id, q.Get("job_id")))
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
