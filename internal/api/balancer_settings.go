package api

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/store"
	"io"
	"net/http"
)

// A partial update from an older UI must not reset newer policy fields.
func (s *Server) balancerSettings(w http.ResponseWriter, r *http.Request) {
	var body []byte
	limits := store.BalancerLimits()
	if r.Method == http.MethodPost {
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
		var fields map[string]json.RawMessage
		if err != nil || json.Unmarshal(body, &fields) != nil || len(fields) == 0 {
			http.Error(w, "invalid settings", http.StatusBadRequest)
			return
		}
		for key, v := range fields {
			if _, ok := limits[key]; (!ok && key != "select_by_quality" && key != "ip_control") || string(v) == "null" {
				http.Error(w, "invalid setting", http.StatusBadRequest)
				return
			}
		}
		s.balancerSettingsMu.Lock()
		defer s.balancerSettingsMu.Unlock()
	}
	b, err := s.store.BalancerSettingsChecked()
	if err != nil {
		http.Error(w, "settings unavailable", http.StatusInternalServerError)
		return
	}
	if body == nil {
		writeJSON(w, struct {
			store.BalancerSettings
			Recommended store.BalancerSettings `json:"recommended"`
			Limits      map[string][2]float64  `json:"limits"`
		}{b, store.RecommendedBalancerSettings(), limits})
		return
	}
	if json.Unmarshal(body, &b) != nil || b.Validate() != nil {
		http.Error(w, "invalid settings", http.StatusBadRequest)
		return
	}
	if err = s.store.SetBalancerSettings(b); err != nil {
		http.Error(w, "settings not saved", http.StatusInternalServerError)
		return
	}
	if s.bal != nil {
		s.bal.ApplySettings(b)
	}
	if s.ctrl != nil {
		s.ctrl.ApplyBalancerSettings(b)
	}
	s.store.AddEvent("balancer", "ok", "настройки балансировщика обновлены", "{}")
	writeJSON(w, map[string]any{"ok": true, "settings": b})
}
