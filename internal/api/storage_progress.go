package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/util"
)

// The deletion gate is held for the whole job. Progress uses a separate lock
// so polling never has to wait for snapshot verification or disk I/O.
type storageTracker struct {
	mu      sync.Mutex
	current storageProgress
}
type storageProgress struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Stage  string `json:"stage"`
	Freed  int64  `json:"freed"`
	Total  int64  `json:"total"`
	Error  string `json:"error,omitempty"`
}

func (t *storageTracker) begin() storageProgress {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.current = storageProgress{ID: util.RandomHex(16), Status: "running", Stage: "checking"}
	return t.current
}
func (t *storageTracker) snapshot() storageProgress {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.current.ID == "" {
		return storageProgress{Status: "idle", Stage: "idle"}
	}
	return t.current
}
func (t *storageTracker) update(stage string, freed, total int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.current.Stage = stage
	t.current.Freed = freed
	t.current.Total = total
}

// Do not announce a terminal status until the refreshed view can be requested.
func (s *Server) finishStorage(err error) {
	t := &s.storageJob
	t.mu.Lock()
	defer t.mu.Unlock()
	t.current.Status = "done"
	if err != nil {
		t.current.Status = "error"
		t.current.Error = err.Error()
	}
	t.current.Stage = t.current.Status
	s.storageMu.Unlock()
}
func (s *Server) storageStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Context().Value(apiKeyCtxKey{}) != nil {
		http.Error(w, "admin session required", 403)
		return
	}
	writeJSON(w, s.storageJob.snapshot())
}
func storageAccepted(w http.ResponseWriter, p storageProgress) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	writeJSON(w, p)
}

// Ownership of storageMu passes to this worker. Closing the browser must not
// cancel a confirmed cleanup. Never include request data or paths in status.
func (s *Server) runStorageJob(state storageState, token string) {
	var err error
	defer func() {
		if recover() != nil {
			err = errors.New("Не удалось подтвердить очистку. Проверьте хранилище.")
		}
		s.finishStorage(err)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	report := s.storageView(ctx, state)
	if err = s.cleanStorage(ctx, &report, token); err != nil {
		return
	}
	s.storageJob.update("measuring", report.LastBytes, report.Reclaimable)
	fresh := s.storageView(ctx, report.storageState)
	if fresh.Partial || ctx.Err() != nil {
		err = errors.New("Файлы удалены, но пересчёт места не завершён. Обновите данные.")
	}
}

// Storage is measured in decimal units, unlike the binary traffic counters.
func storageAmount(n int64) string {
	unit, scale := "МБ", 1e6
	if n >= 1e9 {
		unit, scale = "ГБ", 1e9
	} else if n < 1e6 {
		return util.HumanBytes(n)
	}
	return strings.Replace(fmt.Sprintf("%.2f %s", float64(n)/scale, unit), ".", ",", 1)
}
