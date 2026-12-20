package api

// rollback_watchdog.go — HTTP/Store-слой авто-отката самообновления.
//
// Логика сторожа (backup/restore бинаря, health-check, detached-процесс,
// маркер и долговечный результат) вынесена в internal/panelupdate (этап 1.4).
// Здесь остаётся только то, что требует Server: настройки из БД, пути-переопределения
// из тестов и два HTTP-эндпоинта/хука.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/restore"
)

// rollbackSettings — (enabled, timeoutSec) из settings с дефолтами.
// auto_rollback_enabled по умолчанию ON (нет записи → "1").
func (s *Server) rollbackSettings() (bool, int) {
	enabled := true
	if s.store != nil {
		enabled = truthySetting(s.store.GetSetting(panelupdate.SettingAutoRollbackEnabled, "1"))
	}
	to := panelupdate.DefaultRollbackTimeoutSec
	if s.store != nil {
		if raw := s.store.GetSetting(panelupdate.SettingRollbackTimeoutSec, ""); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 600 {
				to = n
			}
		}
	}
	return enabled, to
}

// markerPath возвращает путь маркера для Server (field если задан, иначе const).
func (s *Server) markerPath() string {
	if s.rollbackMarkerPath != "" {
		return s.rollbackMarkerPath
	}
	return panelupdate.PanelRollbackMarker
}

func (s *Server) resultPath() string {
	if s.rollbackResultPath != "" {
		return s.rollbackResultPath
	}
	return panelupdate.PanelRollbackResult
}

// PublishPendingRollback — вызывается при старте панели: если watchdog оставил
// одноразовый маркер отката, публикует событие update/error, переносит данные
// в долговечный результат (RB-06), затем удаляет маркер.
//
// RB-06: долговечный результат пишется ДО удаления маркера; при ошибке AddEvent
// маркер НЕ удаляется (не теряем доказательство для повторной попытки).
func (s *Server) PublishPendingRollback() {
	if s.store == nil {
		return
	}
	mp := s.markerPath()
	m, err := panelupdate.ReadRollbackMarker(mp)
	if err != nil {
		return
	}

	// RB-06: переносим в долговечный результат ДО удаления маркера.
	status := "rolled_back"
	if !m.Restored {
		status = "failed"
	}
	_ = panelupdate.WriteUpdateResult(s.resultPath(), panelupdate.UpdateResult{
		Status:          status,
		TargetVersion:   m.To,
		PreviousVersion: m.From,
		RollbackReason:  m.Reason,
		RollbackAt:      m.Timestamp,
		Restored:        m.Restored,
	})

	meta, _ := json.Marshal(m)
	msg := fmt.Sprintf("авто-откат обновления: восстановлена предыдущая версия (целевая %s) — причина: %s", m.To, m.Reason)
	if err := s.store.AddEvent("update/error", "error", msg, string(meta)); err != nil {
		// RB-06: не удаляем маркер при ошибке AddEvent — не теряем событие.
		return
	}
	os.Remove(mp)
}

// GET /api/system/panel-update/result — итог последнего обновления:
// rolled_back | failed | applied | idle (для UI-статуса и кнопки «Проверить сейчас»).
//
// RB-06: сначала долговечный результат (переживает публикацию маркера),
// затем одноразовый маркер (ещё не опубликован), затем volatile update state.
// idle ≠ applied (без обновления не должно быть «applied»).
func (s *Server) panelUpdateResult(w http.ResponseWriter, r *http.Request) {
	// 1. Долговечный результат (переживает публикацию).
	if res, err := panelupdate.ReadUpdateResult(s.resultPath()); err == nil && res != nil {
		result := map[string]any{
			"status":           res.Status,
			"version":          s.version,
			"rollback_reason":  res.RollbackReason,
			"rollback_at":      res.RollbackAt,
			"restored":         res.Restored,
			"target_version":   res.TargetVersion,
			"previous_version": res.PreviousVersion,
			"error":            res.Error,
			"job_id":           res.JobID,
			"channel":          res.Channel,
			"commit":           res.Commit,
			"steps":            res.Steps,
		}
		// Worker publishes applied before the private receipt and lock release.
		if q := r.URL.Query(); q.Has("continue_to") {
			result["continuation_ready"] = res.Status == "applied" && res.JobID == q.Get("job_id") &&
				!restore.RestoreLockHeld(restoreDBPath()) && s.verifyUpdateContinuation(q.Get("continue_to"), res.JobID) == nil
		}
		writeJSON(w, result)
		return
	}
	// 2. Одноразовый маркер (ещё не опубликован через PublishPendingRollback).
	if m, err := panelupdate.ReadRollbackMarker(s.markerPath()); err == nil && m != nil {
		status := "rolled_back"
		if !m.Restored {
			status = "failed" // RB-06: failed restore ≠ rolled_back-success
		}
		writeJSON(w, map[string]any{
			"status":           status,
			"version":          s.version,
			"rollback_reason":  m.Reason,
			"rollback_at":      m.Timestamp,
			"restored":         m.Restored,
			"target_version":   m.To,
			"previous_version": m.From,
		})
		return
	}
	// 3. Volatile update state.
	state := s.panelUpdateSnapshot()
	if state.Status == "error" {
		writeJSON(w, map[string]any{"status": "failed", "error": state.Err, "version": s.version})
		return
	}
	if state.Status == "downloading" || state.Status == "ready" || state.Status == "installing" {
		writeJSON(w, map[string]any{"status": state.Status, "version": state.Version})
		return
	}
	// idle — не applied (RB-06).
	writeJSON(w, map[string]any{"status": "idle", "version": s.version})
}
