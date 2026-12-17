package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/restore"
	"github.com/kambarro/xkit-panel/internal/sysinfo"
	"github.com/kambarro/xkit-panel/internal/util"
)

type storageSettings struct {
	Auto          bool `json:"auto"`
	Keep          int  `json:"keep"`
	MinHours      int  `json:"min_hours"`
	IntervalHours int  `json:"interval_hours"`
	Warn          int  `json:"warn_pct"`
	Critical      int  `json:"critical_pct"`
	SoftMB        int  `json:"soft_mb"`
}

func (v storageSettings) valid() bool {
	return v.Keep >= 2 && v.Keep <= 10 && v.MinHours >= 24 && v.MinHours <= 720 && v.IntervalHours >= 1 && v.IntervalHours <= 168 && v.Warn >= 50 && v.Warn < v.Critical && v.Critical <= 99 && v.SoftMB >= 100 && v.SoftMB <= 102400
}

type storageState struct {
	Settings  storageSettings `json:"settings"`
	LastAt    int64           `json:"last_at"`
	LastBytes int64           `json:"last_bytes"`
	Alert     int             `json:"alert"`
	Oversize  bool            `json:"oversize"`
	Checked   int64           `json:"checked"`
}
type storageReport struct {
	storageState
	sysinfo.StorageUsage
	panelupdate.StoragePlan
}

// A restored database must not silently enable deletion on a different host.
func storageStatePath() string {
	return filepath.Join(filepath.Dir(restoreDBPath()), "storage-policy.json")
}
func loadStorageState() (storageState, error) {
	var state storageState
	b, e := os.ReadFile(storageStatePath())
	if os.IsNotExist(e) {
		state.Settings = storageSettings{Keep: 2, MinHours: 24, IntervalHours: 24, Warn: 80, Critical: 90, SoftMB: 1024}
		return state, nil
	}
	if e != nil || json.Unmarshal(b, &state) != nil || !state.Settings.valid() {
		return storageState{}, errors.New("invalid storage policy")
	}
	return state, nil
}
func (st storageState) save() error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return util.WriteFileAtomic(storageStatePath(), b, 0600)
}
func storagePaths() panelupdate.StoragePaths {
	return panelupdate.StoragePaths{DB: restoreDBPath(), Temp: os.TempDir(), Dev: panelupdate.CurrentBuild().Channel == "dev"}
}
func (s *Server) storageView(ctx context.Context, state storageState) storageReport {
	p := storagePaths()
	cfg := state.Settings
	r := storageReport{storageState: state, StorageUsage: sysinfo.MeasureStorage(ctx, p.DB, s.backupDir, panelupdate.PanelBinPath, p.Temp)}
	plan, err := p.Plan(ctx, cfg.Keep, cfg.MinHours, time.Now())
	r.StoragePlan = plan
	if r.History == nil {
		r.History = []panelupdate.StorageJob{}
	}
	update := s.panelUpdateSnapshot()
	switch {
	case err != nil || r.Partial:
		r.Blocked = "Не удалось полностью проверить хранилище"
	case update.Status == "downloading" || update.Status == "ready" || update.Status == "installing" || restore.RestoreLockHeld(p.DB):
		r.Blocked = "Идёт обновление или восстановление"
	}
	if r.Blocked != "" {
		r.Token = ""
		r.Reclaimable = 0
	}
	return r
}

func (s *Server) cleanStorage(ctx context.Context, r *storageReport, token string) error {
	if r.Blocked != "" || token == "" || token != r.Token {
		return errors.New("обновите список перед очисткой")
	}
	// Prevent a new in-process download or restore during the final check. The
	// worker and external restore commands share the OS lock inside Clean.
	if !runMu.TryLock() {
		return errors.New("занято восстановлением")
	}
	defer runMu.Unlock()
	if running {
		return errors.New("занято восстановлением")
	}
	if !s.panelUpdateMu.TryLock() {
		return errors.New("занято обновлением")
	}
	defer s.panelUpdateMu.Unlock()
	switch s.panelUpdate.Status {
	case "ready", "downloading", "installing":
		return errors.New("занято обновлением")
	}
	now := time.Now()
	s.storageJob.update("verifying", 0, r.Reclaimable)
	n, err := storagePaths().CleanWithProgress(ctx, r.Settings.Keep, r.Settings.MinHours, now, token, func(n int64) { s.storageJob.update("deleting", n, r.Reclaimable) })
	if err != nil {
		s.store.AddEvent("storage", "warn", fmt.Sprintf("Очистка прервана, освобождено %s. Проверьте снимки и обновите список.", storageAmount(n)), "{}")
		return errors.New("очистка прервана: проверьте снимки и обновите список")
	}
	r.LastAt = time.Now().Unix()
	r.LastBytes = n
	s.store.AddEvent("storage", "ok", fmt.Sprintf("Очистка обновлений: освобождено %s", storageAmount(n)), "{}")
	if r.save() != nil {
		return errors.New("очистка выполнена, но результат не записан")
	}
	return nil
}

func (s *Server) storage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Context().Value(apiKeyCtxKey{}) != nil {
		http.Error(w, "admin session required", 403)
		return
	}
	if !s.storageMu.TryLock() {
		if p := s.storageJob.snapshot(); r.Method == http.MethodGet && p.Status == "running" {
			storageAccepted(w, p)
			return
		}
		http.Error(w, "Проверка уже выполняется", 409)
		return
	}
	transferred := false
	defer func() {
		if !transferred {
			s.storageMu.Unlock()
		}
	}()
	state, err := loadStorageState()
	if err != nil {
		http.Error(w, "Ошибка чтения настроек хранилища", 500)
		return
	}
	var req struct {
		Action   string           `json:"action"`
		Token    string           `json:"token"`
		Settings *storageSettings `json:"settings"`
	}
	if r.Method == http.MethodPost {
		media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if media != "application/json" {
			http.Error(w, "JSON required", 415)
			return
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid request", 400)
			return
		}
		switch req.Action {
		case "configure":
			if req.Settings == nil || !req.Settings.valid() || req.Token != "" {
				http.Error(w, "invalid storage settings", 400)
				return
			}
			state.Settings = *req.Settings
			state.Checked = time.Now().Unix()
			if state.save() != nil {
				http.Error(w, "Настройки не сохранены", 500)
				return
			}
			s.store.AddEvent("storage", "ok", fmt.Sprintf("Настройки хранилища изменены: автоочистка=%t, сохранять точек: %d", state.Settings.Auto, state.Settings.Keep), "{}")
		case "clean":
			if req.Settings != nil {
				http.Error(w, "invalid request", 400)
				return
			}
			if _, e := hex.DecodeString(req.Token); e != nil || len(req.Token) != 64 {
				http.Error(w, "Обновите список перед очисткой", 409)
				return
			}
			p := s.storageJob.begin()
			transferred = true
			go s.runStorageJob(state, req.Token)
			storageAccepted(w, p)
			return
		default:
			http.Error(w, "unknown action", 400)
			return
		}
	}
	writeJSON(w, s.storageView(r.Context(), state))
}

func (s *Server) StartStorage(parent context.Context) context.CancelFunc {
	ctx, cancel := context.WithCancel(parent)
	go func() {
		timer := time.NewTimer(2 * time.Minute)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				s.storageTick(ctx, time.Now())
				timer.Reset(15 * time.Minute)
			}
		}
	}()
	return cancel
}
func (s *Server) storageTick(ctx context.Context, now time.Time) {
	if !s.storageMu.TryLock() {
		return
	}
	autoJob := false
	var jobErr error
	defer func() {
		if autoJob {
			s.finishStorage(jobErr)
		} else {
			s.storageMu.Unlock()
		}
	}()
	state, err := loadStorageState()
	if err != nil {
		return
	}
	cfg := state.Settings
	if state.Checked > 0 && now.Unix()-state.Checked < int64(cfg.IntervalHours)*3600 {
		return
	}
	r := s.storageView(ctx, state)
	if ctx.Err() != nil {
		return
	}
	if cfg.Auto && r.Blocked == "" && r.Reclaimable > 0 {
		autoJob = true
		s.storageJob.begin()
		if jobErr = s.cleanStorage(ctx, &r, r.Token); jobErr != nil {
			return
		}
		s.storageJob.update("measuring", r.LastBytes, r.Reclaimable)
		r = s.storageView(ctx, r.storageState)
		if r.Partial || ctx.Err() != nil {
			jobErr = errors.New("Очистка выполнена, пересчёт места не завершён")
			return
		}
	}
	if r.Blocked != "" && cfg.Auto {
		s.store.AddEvent("storage", "warn", "Автоочистка пропущена: "+r.Blocked, "{}")
	}
	if r.Total <= 0 {
		return
	}
	pct := int(100 * (1 - float64(r.Available)/float64(r.Total)))
	level := 0
	if pct >= cfg.Critical {
		level = 2
	} else if pct >= cfg.Warn {
		level = 1
	}
	large := r.Jobs > int64(cfg.SoftMB)*1000000
	if level > r.Alert || large && !r.Oversize {
		msg := fmt.Sprintf("Диск: заполнение %d%% с учётом резерва. История обновлений: %d МБ (порог %d МБ).", pct, r.Jobs/1000000, cfg.SoftMB)
		severity := "warn"
		if level == 2 {
			severity = "error"
		}
		s.store.AddEvent("storage", severity, msg, "{}")
		if s.ctrl != nil && s.ctrl.NotifyAdmin != nil {
			notify, stop := context.WithTimeout(ctx, 10*time.Second)
			defer stop()
			_ = s.ctrl.NotifyAdmin(notify, msg)
		}
	}
	r.Alert = level
	r.Oversize = large
	r.Checked = now.Unix()
	if r.save() != nil {
		s.store.AddEvent("storage", "warn", "Не удалось записать результат диагностики хранилища", "{}")
	}
}
