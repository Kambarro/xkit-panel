package api

// backup_api.go — HTTP-слой бэкапов панели. Логика — в internal/backupapi
// (этап 1.4, шаг 2.5). Здесь только установка менеджера и тонкие обёртки.
//
// GET  /api/backup — настройки + список
// POST /api/backup/settings — сохранить настройки
// POST /api/backup/create — создать бэкап сейчас
// GET  /api/backup/download?name=... — скачать бэкап

import (
	"net/http"

	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/backupapi"
)

// SetBackupManager — менеджер и каталог бэкапов (ставятся из main.go).
func (s *Server) SetBackupManager(m *backup.Manager, dir string) { s.backupMgr = m; s.backupDir = dir }

// backupAPI собирает домен на текущее состояние Server.
func (s *Server) backupAPI() *backupapi.API {
	return backupapi.New(backupapi.Deps{
		Store: s.store,
		Mgr:   func() *backup.Manager { return s.backupMgr },
		Dir:   func() string { return s.backupDir },
	})
}

func (s *Server) backupStatus(w http.ResponseWriter, r *http.Request) {
	if s.auth != nil && !s.requireOwnerSession(w, r) {
		return
	}
	s.backupAPI().BackupStatus(w, r)
}

func (s *Server) backupConfigure(w http.ResponseWriter, r *http.Request) {
	if s.auth != nil && !s.requireOwnerJSON(w, r) {
		return
	}
	s.backupAPI().BackupConfigure(w, r)
}

func (s *Server) backupCreate(w http.ResponseWriter, r *http.Request) {
	if s.auth != nil && (!s.requireOwnerSession(w, r) || !samePanelOrigin(w, r)) {
		return
	}
	s.backupAPI().BackupCreate(w, r)
}

func (s *Server) backupDownload(w http.ResponseWriter, r *http.Request) {
	if s.auth != nil && !s.requireOwnerSession(w, r) {
		return
	}
	s.backupAPI().BackupDownload(w, r)
}
