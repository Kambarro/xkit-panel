package api

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/systemapi"
)

func (s *Server) requireDNSOwner(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("Cache-Control", "no-store")
	if !s.requireOwnerJSON(w, r) {
		return false
	}
	user, change := s.auth.PanelSession(r)
	if user == "" || change || user != s.auth.AdminUsername() {
		http.Error(w, "forbidden", 403)
		return false
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected query", 400)
		return false
	}
	return true
}

// Diagnostics never accept a destination from the browser.
func (s *Server) requireDNSCheck(w http.ResponseWriter, r *http.Request) bool {
	if !s.requireDNSOwner(w, r) {
		return false
	}
	var req *struct{}
	if json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 256), &req, json.RejectUnknownMembers(true)) != nil || req == nil {
		http.Error(w, "expected {}", 400)
		return false
	}
	return true
}

func (s *Server) checkServerDNS(w http.ResponseWriter, r *http.Request) {
	if !s.requireDNSCheck(w, r) {
		return
	}
	if !s.dnsBusy.CompareAndSwap(false, true) {
		http.Error(w, "busy", 409)
		return
	}
	defer s.dnsBusy.Store(false)
	// Reference data must not consume the DNS measurement budget.
	dns := systemapi.CheckServerDNS(r.Context())
	ctx, stop := context.WithTimeout(r.Context(), time.Second)
	defer stop()
	var hosts []string
	if data, err := probeMasterSnapshot(ctx); err == nil {
		hosts = balancer.ConfiguredDNSHosts(data)
	}
	var budget int
	if bs, err := s.store.BalancerSettingsCheckedContext(ctx); err == nil {
		budget = bs.ProbeTimeoutSec
	}
	report := struct {
		systemapi.DNSReport
		XrayDisk     []string `json:"xray_disk"`
		ProbeSeconds int      `json:"probe_seconds"`
	}{dns, hosts, budget}
	writeJSON(w, report)
}
