package api

import (
	"context"
	"net/http"
	"time"

	"github.com/kambarro/xkit-panel/internal/dnssystem"
)

func (s *Server) systemDNS(w http.ResponseWriter, r *http.Request) {
	if !s.requireDNSOwner(w, r) {
		return
	}
	respond := func(code int, result dnssystem.Response) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		writeJSON(w, result)
	}
	req, ok := dnssystem.Decode(r.Body)
	if !ok || r.URL.RawQuery != "" || r.URL.ForceQuery {
		respond(400, dnssystem.Failure("invalid"))
		return
	}
	cookie, err := r.Cookie("xkit_session")
	if err != nil || cookie.Value == "" {
		respond(403, dnssystem.Failure("session"))
		return
	}
	// The worker can also report busy, but only admission knows no vote was attempted.
	rejectBusy := func() {
		if req.Action == "confirm" {
			w.Header().Set("X-XKIT-DNS-Confirm", "not-started")
		}
		respond(http.StatusConflict, dnssystem.Failure("busy"))
	}
	// An emergency veto must not queue behind a diagnostic lookup or a DB read.
	if req.Action != "rollback" {
		if !s.dnsBusy.CompareAndSwap(false, true) {
			rejectBusy()
			return
		}
		defer s.dnsBusy.Store(false)
	}
	if req.Action == "apply" || req.Action == "confirm" {
		if !s.reserveSystemDNS() {
			rejectBusy()
			return
		}
		defer s.pathGuard.Unlock()
	}
	standard := restoreDBPath() == dnssystem.DefaultDB
	if !standard && req.Action != "status" && req.Action != "check" && req.Action != "rollback" {
		respond(409, dnssystem.Failure("custom_db"))
		return
	}
	var budget int
	if req.Action != "rollback" && req.Action != "status" {
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if bs, e := s.store.BalancerSettingsCheckedContext(ctx); e == nil {
			budget = bs.ProbeTimeoutSec
		}
	}
	result := dnssystem.Execute(r.Context(), cookie.Value, budget, req, s.checkSystemDNSNodes)
	if !standard {
		result.Writable = false
		result.Reason = "custom_db"
	}
	code := 200
	if result.State == "error" || result.Reason == "verification_failed" || result.Reason == "nodes_unverified" || result.State == "conflict" && req.Action != "status" && req.Action != "check" {
		code = 409
	}
	switch req.Action {
	case "apply", "confirm", "rollback":
		level := "ok"
		if code != 200 || result.State != "confirmed" {
			level = "warn"
		}
		s.store.AddEvent("dns_system", level, "Системный DNS: "+req.Action+" → "+result.State, "{}")
	}
	respond(code, result)
}

// Reject competing panel jobs before handing off to the worker. The worker
// holds the same restore flock as Recovery and updates until the final vote.
func (s *Server) reserveSystemDNS() bool {
	if !runMu.TryLock() {
		return false
	}
	defer runMu.Unlock()
	if running || !s.panelUpdateMu.TryLock() {
		return false
	}
	defer s.panelUpdateMu.Unlock()
	switch s.panelUpdate.Status {
	case "ready", "downloading", "installing":
		return false
	}
	if !s.pathGuard.TryLock() {
		return false
	}
	applyJobsMu.Lock()
	defer applyJobsMu.Unlock()
	busy := len(surveyReserved) > 0
	for _, job := range applyJobs {
		job.mu.Lock()
		busy = busy || job.running
		job.mu.Unlock()
	}
	if busy {
		s.pathGuard.Unlock()
	}
	return !busy
}
