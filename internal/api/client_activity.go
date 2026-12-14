package api

import (
	"context"
	"net/http"
	"time"

	"github.com/kambarro/xkit-panel/internal/clientactivity"
	"github.com/kambarro/xkit-panel/internal/store"
)

// StartClientActivity observes statistics in bulk without resetting them or
// changing the accounting and connection checks used by the balancer.
func (s *Server) StartClientActivity(parent context.Context) func() {
	if s.xray == nil {
		return func() {}
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(clientactivity.PollInterval)
		defer ticker.Stop()
		var previous time.Time
		for ctx.Err() == nil {
			request, finish := context.WithTimeout(ctx, 2*time.Second)
			stats, measured, err := s.xray.ActivityStats(request)
			finish()
			if err != nil || measured.After(previous) {
				s.activity.Observe(measured, stats, err)
				previous = measured
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return func() { cancel(); <-done }
}

type activitySummary struct {
	Active  int `json:"clients_active"`
	Known   int `json:"clients_activity_known"`
	Unknown int `json:"clients_activity_unknown"`
}

func summarizeActivity(clients []store.Client, snapshot clientactivity.Snapshot) (out activitySummary) {
	for _, c := range clients {
		switch snapshot.ForClient(c.Email, c.Enabled).State {
		case clientactivity.Active:
			out.Active++
			out.Known++
		case clientactivity.Recent, clientactivity.Idle:
			out.Known++
		case clientactivity.Unknown:
			out.Unknown++
		}
	}
	return
}

func (s *Server) clientsActivity(w http.ResponseWriter, r *http.Request) {
	clients, err := s.store.AllClientsContext(r.Context())
	if err != nil {
		http.Error(w, "client activity unavailable", http.StatusServiceUnavailable)
		return
	}
	snapshot := s.activity.Snapshot(time.Now())
	data := make(map[string]clientactivity.Status, len(clients))
	for _, c := range clients {
		data[c.Email] = snapshot.ForClient(c.Email, c.Enabled)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, struct {
		activitySummary
		Clients map[string]clientactivity.Status `json:"clients"`
	}{summarizeActivity(clients, snapshot), data})
}
