package api

import (
	"encoding/json/v2"
	"net/http"

	"github.com/kambarro/xkit-panel/internal/systemapi"
)

func (s *Server) checkConfiguredResolvers(w http.ResponseWriter, r *http.Request) {
	if !s.requireDNSOwner(w, r) {
		return
	}
	var req struct {
		Source string `json:"source"`
	}
	if json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 256), &req, json.RejectUnknownMembers(true)) != nil || req.Source != "xray" {
		http.Error(w, "unknown source", 400)
		return
	}
	if !s.dnsBusy.CompareAndSwap(false, true) {
		http.Error(w, "busy", 409)
		return
	}
	defer s.dnsBusy.Store(false)
	raw, err := probeMasterSnapshot(r.Context())
	if err != nil {
		http.Error(w, "snapshot unavailable", 503)
		return
	}
	report, err := systemapi.CheckXrayResolvers(r.Context(), raw)
	if err != nil {
		http.Error(w, "no readable DNS configuration", 422)
		return
	}
	writeJSON(w, report)
}
