package api

import (
	"database/sql"
	"encoding/json/v2"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func (s *Server) rental(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Target   string `json:"target"`
		ID       string `json:"id"`
		Expected *int64 `json:"expected"`
		Value    string `json:"value"`
	}
	if r.Method == http.MethodPost {
		if !s.requireOwnerJSON(w, r) {
			return
		}
		err := json.UnmarshalRead(http.MaxBytesReader(w, r.Body, 4096), &req, json.RejectUnknownMembers(true))
		if err != nil || req.Expected == nil || *req.Expected < 0 {
			http.Error(w, "Укажите объект, текущий и новый срок аренды", 400)
			return
		}
	} else {
		if !s.requireOwnerSession(w, r) {
			return
		}
		q := r.URL.Query()
		req.Target, req.ID = q.Get("target"), q.Get("id")
	}
	var expiry int64
	var err error
	switch {
	case req.Target == "master" && req.ID == "":
		err = s.store.DB().QueryRow(`SELECT COALESCE((SELECT value FROM settings WHERE key='master_expiry'), '0')`).Scan(&expiry)
	case req.Target == "node" && strings.TrimSpace(req.ID) != "":
		err = s.store.DB().QueryRow(`SELECT expiry FROM nodes WHERE id=?`, req.ID).Scan(&expiry)
	default:
		http.Error(w, "Неверный объект аренды", 400)
		return
	}
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "Нода не найдена", 404)
		return
	}
	if err != nil || expiry < 0 || time.Unix(expiry, 0).UTC().Year() > 9999 {
		http.Error(w, "Не удалось прочитать срок аренды", 500)
		return
	}
	now := time.Now().UTC()
	if req.Expected != nil {
		if *req.Expected != expiry {
			err = store.ErrRentalChanged
		} else {
			expiry, err = store.RentalExpiry(now, expiry, req.Value)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
			err = s.store.SaveRental(req.Target, req.ID, *req.Expected, expiry)
		}
		if errors.Is(err, store.ErrRentalChanged) {
			http.Error(w, "Срок аренды изменился. Обновите данные", 409)
			return
		}
		if err != nil {
			http.Error(w, "Не удалось сохранить срок аренды", 500)
			return
		}
	}
	date := ""
	if expiry != 0 {
		date = time.Unix(expiry, 0).UTC().Format(time.DateOnly)
	}
	writeJSON(w, map[string]any{"ok": true, "target": req.Target, "id": req.ID, "expiry": expiry,
		"today": now.Format(time.DateOnly), "date": date, "days": store.RentalDays(now, expiry)})
}
