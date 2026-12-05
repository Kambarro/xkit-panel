package backupapi

// Тесты домена бэкапов: защита от path traversal при скачивании, отказ без
// менеджера, валидация числовых настроек.

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func newAPI(t *testing.T, withMgr bool) *API {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "bk.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	a := New(Deps{Store: st, Dir: func() string { return t.TempDir() }})
	if !withMgr {
		a = New(Deps{Store: st})
	}
	return a
}

func TestDownloadRejectsTraversalAndForeignNames(t *testing.T) {
	a := newAPI(t, false)
	for _, name := range []string{"../etc/passwd", "xkit-panel-backup-../../x.tar.gz", "evil.tar.gz", "xkit-panel-backup-1.zip", ""} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/backup/download?name="+name, nil)
		a.BackupDownload(w, req)
		if w.Code != http.StatusBadRequest {
			t.Errorf("name=%q: status=%d, want 400", name, w.Code)
		}
	}
}

func TestStatusWithoutManagerIs503(t *testing.T) {
	a := newAPI(t, false)
	w := httptest.NewRecorder()
	a.BackupStatus(w, httptest.NewRequest(http.MethodGet, "/api/backup", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d, want 503", w.Code)
	}
}

func TestConfigureRejectsNegativeNumbers(t *testing.T) {
	a := newAPI(t, false)
	w := httptest.NewRecorder()
	a.BackupConfigure(w, httptest.NewRequest(http.MethodPost, "/api/backup/settings",
		strings.NewReader(`{"backup_interval_h":"-1"}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400", w.Code)
	}
	w = httptest.NewRecorder()
	a.BackupConfigure(w, httptest.NewRequest(http.MethodPost, "/api/backup/settings",
		strings.NewReader(`{"backup_interval_h":"мусор"}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("мусор: status=%d, want 400", w.Code)
	}
}

func TestConfigureSavesKnownKeysOnly(t *testing.T) {
	a := newAPI(t, false)
	w := httptest.NewRecorder()
	a.BackupConfigure(w, httptest.NewRequest(http.MethodPost, "/api/backup/settings",
		strings.NewReader(`{"backup_keep_days":"7","unknown_key":"x"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	if got := a.Store.GetSetting("backup_keep_days", ""); got != "7" {
		t.Fatalf("настройка не сохранена: %q", got)
	}
	if got := a.Store.GetSetting("unknown_key", ""); got != "" {
		t.Fatalf("посторонний ключ записан: %q", got)
	}
}