package api

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
)

// A server name is not an identity. Bind the report to the same enabled
// installation before and after the (potentially slow) management request.
func (s *Server) diagnoseNodeDNS(w http.ResponseWriter, r *http.Request) {
	if !s.requireDNSOwner(w, r) {
		return
	}
	var req struct {
		ID    string `json:"id"`
		Scope string `json:"scope"`
	}
	if json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 1024), &req, json.RejectUnknownMembers(true)) != nil || req.ID == "" || req.ID != strings.TrimSpace(req.ID) || (req.Scope != "node" && req.Scope != "awg") {
		http.Error(w, "invalid target", 400)
		return
	}
	if !s.dnsBusy.CompareAndSwap(false, true) {
		http.Error(w, "busy", 409)
		return
	}
	defer s.dnsBusy.Store(false)
	unavailable := func() { writeJSON(w, map[string]string{"state": "unavailable"}) }
	ctx, stop := context.WithTimeout(r.Context(), 30*time.Second)
	defer stop()
	target, err := s.dnsIdentity(ctx, req.ID)
	if err != nil || req.Scope == "awg" && !target.AWG {
		unavailable()
		return
	}
	n := s.getNode(req.ID)
	if n == nil || !n.Enabled || n.Health == "provisioning" {
		unavailable()
		return
	}
	var report nodesapi.NodeDNSReport
	if req.Scope == "awg" {
		report.DNSReport, err = s.checkAWGDNS(ctx, req.ID)
	} else {
		report, err = s.nodesAPI().CheckNodeDNS(ctx, *n)
	}
	if err != nil || ctx.Err() != nil {
		unavailable()
		return
	}
	if current, e := s.dnsIdentity(ctx, req.ID); e != nil || current != target {
		unavailable()
		return
	}
	var budget int
	if bs, e := s.store.BalancerSettingsCheckedContext(ctx); e == nil {
		budget = bs.ProbeTimeoutSec
	}
	writeJSON(w, struct {
		nodesapi.NodeDNSReport
		ProbeSeconds int    `json:"probe_seconds"`
		ID           string `json:"id"`
		Scope        string `json:"scope"`
	}{report, budget, req.ID, req.Scope})
}
