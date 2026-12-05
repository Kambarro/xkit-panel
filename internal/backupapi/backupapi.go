// Package backupapi — HTTP-обвязка бэкапов панели (этап 1.4, шаг 2.5):
// настройки, создание, список, скачивание. Логика перенесена из internal/api;
// менеджер бэкапов и каталог ставятся в рантайме — передаются accessor'ами.
package backupapi

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
)

// API — обработчики домена бэкапов.
type API struct {
	Store *store.Store
	mgr   func() *backup.Manager
	dir   func() string
}

// Deps — зависимости домена.
type Deps struct {
	Store *store.Store
	Mgr   func() *backup.Manager
	Dir   func() string
}

// New — конструктор.
func New(d Deps) *API { return &API{Store: d.Store, mgr: d.Mgr, dir: d.Dir} }

func (a *API) backupMgrOrNil() *backup.Manager {
	if a.mgr == nil {
		return nil
	}
	return a.mgr()
}

func (a *API) BackupStatus(w http.ResponseWriter, r *http.Request) {
	if a.backupMgrOrNil() == nil {
		http.Error(w, "backup manager not available", http.StatusServiceUnavailable)
		return
	}
	st := a.backupMgrOrNil().Settings()
	httpx.WriteJSON(w, map[string]any{
		"enabled": st.Enabled, "interval_h": st.IntervalH, "keep_days": st.KeepDays,
		"keep_min": st.KeepMin, "tg_send": st.TGSend, "last_backup": st.LastBackup,
		"backups": a.backupMgrOrNil().List(),
	})
}

func (a *API) BackupConfigure(w http.ResponseWriter, r *http.Request) {
	var body map[string]string
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	allowed := map[string]bool{"backup_enabled": true, "backup_interval_h": true, "backup_keep_days": true, "backup_keep_min": true, "backup_tg_send": true}
	for k, v := range body {
		if !allowed[k] {
			continue
		}
		// числовые — валидация (урок: не ломать арифметику тикера мусором)
		if k != "backup_enabled" && k != "backup_tg_send" {
			if n, err := strconv.Atoi(v); err != nil || n < 0 {
				http.Error(w, k+" должно быть целым >= 0", 400)
				return
			}
		}
		a.Store.SetSetting(k, v)
	}
	a.Store.AddEvent("backup", "info", "настройки бэкапа изменены", "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true})
}

func (a *API) BackupCreate(w http.ResponseWriter, r *http.Request) {
	if a.backupMgrOrNil() == nil {
		http.Error(w, "backup manager not available", http.StatusServiceUnavailable)
		return
	}
	path, err := a.backupMgrOrNil().Create(r.Context())
	if err != nil {
		http.Error(w, "бэкап не удался: "+err.Error(), 500)
		return
	}
	httpx.WriteJSON(w, map[string]any{"ok": true, "file": filepath.Base(path)})
}

func (a *API) BackupDownload(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" || strings.ContainsAny(name, "/\\") || !strings.HasPrefix(name, "xkit-panel-backup-") || !strings.HasSuffix(name, ".tar.gz") {
		http.Error(w, "invalid backup name", 400)
		return
	}
	if a.backupMgrOrNil() == nil {
		http.Error(w, "backup manager not available", http.StatusServiceUnavailable)
		return
	}
	// проверяем что файл есть в списке (не произвольный путь)
	found := false
	for _, b := range a.backupMgrOrNil().List() {
		if b["name"] == name {
			found = true
			break
		}
	}
	if !found {
		http.Error(w, "backup not found", 404)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeFile(w, r, filepath.Join(a.backupDir(), name))
}

// backupDir — каталог бэкапов (пустой, если менеджер не сконфигурирован).
func (a *API) backupDir() string {
	if a.dir == nil {
		return ""
	}
	return a.dir()
}
