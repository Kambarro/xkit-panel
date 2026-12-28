package api

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/kambarro/xkit-panel/internal/notify"
)

// Webhook-настройки (P1 #14). GET/POST /api/webhook, POST /api/webhook/test.
// Хранится в settings: webhook_url, webhook_secret, webhook_events (CSV kind'ов, пусто=все).

func (s *Server) webhookStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	c, err := s.store.WebhookSettings()
	if err != nil {
		http.Error(w, "webhook settings unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, map[string]any{"enabled": c.URL != "", "secret_set": c.Secret != "", "events": c.Events})
}

func (s *Server) webhookConfigure(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URL    *string `json:"url"`
		Secret *string `json:"secret"`
		Events *string `json:"events"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF || body.URL == nil && body.Secret == nil && body.Events == nil {
		http.Error(w, "invalid webhook settings", http.StatusBadRequest)
		return
	}
	if body.URL != nil && *body.URL != "" && !notify.ValidWebhookURL(*body.URL) {
		http.Error(w, "invalid webhook URL", http.StatusBadRequest)
		return
	}
	if err := s.store.SaveWebhookSettings(body.URL, body.Secret, body.Events); err != nil {
		http.Error(w, "webhook settings not saved", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]any{"ok": true})
}

func (s *Server) webhookTest(w http.ResponseWriter, r *http.Request) {
	if s.webhook == nil {
		http.Error(w, "отправка уведомлений по HTTP недоступна", 500)
		return
	}
	if err := s.webhook.Test(); err != nil {
		status := http.StatusBadGateway
		if err == notify.ErrWebhookAddress {
			status = http.StatusBadRequest
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSON(w, map[string]any{"ok": true, "sent": true})
}
