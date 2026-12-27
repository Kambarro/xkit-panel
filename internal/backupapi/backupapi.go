// Package backupapi — HTTP-обвязка бэкапов панели (этап 1.4, шаг 2.5):
// настройки, создание, список, скачивание. Логика перенесена из internal/api;
// менеджер бэкапов и каталог ставятся в рантайме — передаются accessor'ами.
package backupapi

import (
	"encoding/json"
	"mime"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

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
	m := a.backupMgrOrNil()
	st := m.Settings()
	encrypted, err := m.Encrypted()
	tgTime, _ := strconv.ParseInt(a.Store.GetSetting("backup_tg_last", "0"), 10, 64)
	admin, confirmed := a.Store.BackupRecipient()
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, map[string]any{
		"enabled": st.Enabled, "interval_h": st.IntervalH, "keep_days": st.KeepDays,
		"keep_min": st.KeepMin, "tg_send": st.TGSend && confirmed, "tg_confirm": st.TGSend && admin != "" && !confirmed, "last_backup": st.LastBackup,
		"backups": m.List(), "last_verified": m.LastVerified(), "encrypted": encrypted, "policy_error": err != nil,
		"tg_last": tgTime, "tg_failed": a.Store.GetSetting("backup_tg_failed", "0") == "1", "tg_admin": admin,
	})
}

func (a *API) BackupConfigure(w http.ResponseWriter, r *http.Request) {
	var body map[string]string
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&body); err != nil {
		http.Error(w, "неверные настройки", 400)
		return
	}
	if err := backup.Configure(a.backupMgrOrNil(), a.Store, body); err != nil {
		http.Error(w, err.Error(), 400)
		return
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
	f, err := backup.OpenArchive(a.backupDir(), name)
	if err != nil {
		http.Error(w, "backup not found", 404)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	http.ServeContent(w, r, name, time.Time{}, f)
}

// backupDir — каталог бэкапов (пустой, если менеджер не сконфигурирован).
func (a *API) backupDir() string {
	if a.dir == nil {
		return ""
	}
	return a.dir()
}
