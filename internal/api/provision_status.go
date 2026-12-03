package api

import (
	"net/http"
	"sync"
)

const provisionTotalSteps = 7

type ProvisionStatus struct {
	Step  int    `json:"step"`
	Total int    `json:"total"`
	Name  string `json:"name"`
	Done  bool   `json:"done"`
	Error string `json:"error"`
}

var provisionJobs = struct {
	sync.Mutex
	items map[string]ProvisionStatus
}{items: map[string]ProvisionStatus{}}

func provisionSetStep(id string, step int, name string) {
	provisionJobs.Lock()
	provisionJobs.items[id] = ProvisionStatus{Step: step, Total: provisionTotalSteps, Name: name}
	provisionJobs.Unlock()
}

func provisionSetError(id, message string) {
	provisionJobs.Lock()
	status := provisionJobs.items[id]
	status.Total = provisionTotalSteps
	status.Done = true
	status.Error = message
	provisionJobs.items[id] = status
	provisionJobs.Unlock()
}

func provisionSetDone(id string) {
	provisionJobs.Lock()
	provisionJobs.items[id] = ProvisionStatus{Step: provisionTotalSteps, Total: provisionTotalSteps, Name: "Готово", Done: true}
	provisionJobs.Unlock()
}

// GET /api/nodes/provision-status?id — последний живой статус установки/переустановки.
func (s *Server) provisionStatus(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	provisionJobs.Lock()
	status := provisionJobs.items[id]
	provisionJobs.Unlock()
	if status.Total == 0 {
		status.Total = provisionTotalSteps
	}
	writeJSON(w, status)
}
