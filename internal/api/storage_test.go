package api

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStorageManualByDefault(t *testing.T) {
	d := t.TempDir()
	t.Setenv("XKIT_DB", filepath.Join(d, "panel.db"))
	t.Setenv("TMPDIR", d)
	s := NewServer(testStoreAPI(t), nil, "test", "test.invalid")
	s.backupDir = filepath.Join(d, "backups")
	call := func(payload string, want int) map[string]any {
		t.Helper()
		method := "POST"
		if payload == "" {
			method = "GET"
		}
		r := httptest.NewRequest(method, "/api/storage", strings.NewReader(payload))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%d: %s", w.Code, w.Body.String())
		}
		var v map[string]any
		if want == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
				t.Fatal(err)
			}
		}
		return v
	}
	report := call("", 200)
	settings := report["settings"].(map[string]any)
	if settings["auto"] != false || settings["keep"] != float64(2) || report["token"] != "" {
		t.Fatal(report)
	}
	call(`{"action":"clean","token":"unknown"}`, 409)
	call(`{"action":"clean","token":"bad","path":"/tmp"}`, 400)
	call(`{"action":"configure","settings":{"auto":true,"keep":1}}`, 400)
	settings["auto"] = true
	payload, _ := json.Marshal(map[string]any{"action": "configure", "settings": settings})
	call(string(payload), 200)
	if !call("", 200)["settings"].(map[string]any)["auto"].(bool) {
		t.Fatal("not saved")
	}
	now := time.Now().Add(25 * time.Hour)
	s.storageTick(t.Context(), now)
	s.storageTick(t.Context(), now.Add(time.Hour))
	st, err := loadStorageState()
	if err != nil || st.Checked != now.Unix() || st.LastAt != 0 {
		t.Fatal(st, err)
	}
}
