package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
)

// A real snapshot with a disposable staged copy. No HTTP or filesystem mocks.
func TestStorageProgressHTTP(t *testing.T) {
	root := t.TempDir()
	db := filepath.Join(root, "panel.db")
	t.Setenv("XKIT_DB", db)
	t.Setenv("TMPDIR", root)
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewServer(st, nil, "2.0.0", "example.invalid")
	s.backupDir = filepath.Join(root, "backups")
	router := s.Router()
	call := func(ctx context.Context, path, body string, want int) map[string]any {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		req := httptest.NewRequestWithContext(ctx, method, "/api/storage"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("want %d got %d: %s", want, w.Code, w.Body.String())
		}
		if want >= 400 {
			return nil
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	ctx := t.Context()
	if call(ctx, "/status", "", 200)["status"] != "idle" {
		t.Fatal("wrong initial state")
	}
	call(context.WithValue(ctx, apiKeyCtxKey{}, true), "/status", "", 403)
	dir := filepath.Join(root, "update-jobs", "panel-1")
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "candidate")
	if err = os.WriteFile(bin, []byte(strings.Repeat("sample", 250000)), 0700); err != nil {
		t.Fatal(err)
	}
	spec := panelupdate.SnapshotSpec{BinPath: bin, DBPath: db, Dir: filepath.Join(dir, "previous-state"), Build: panelupdate.BuildInfo{Version: "1.9.5", Channel: "main"}}
	if err = panelupdate.CreateSnapshot(spec); err != nil {
		t.Fatal(err)
	}
	digest, _ := panelupdate.FileDigest(bin)
	plan := panelupdate.JobPlan{ID: "panel-1", Tag: "2.0.0", Candidate: bin, Channel: "main", SHA256: digest, StatusPath: filepath.Join(dir, "status.json")}
	for name, value := range map[string]any{"plan.json": plan, "status.json": panelupdate.UpdateResult{JobID: plan.ID, Channel: "main", Status: "applied", TargetVersion: plan.Tag, Version: plan.Tag, PreviousVersion: "1.9.5"}} {
		data, _ := json.Marshal(value)
		if err = os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	preview := call(ctx, "", "", 200)
	if preview["token"] == "" {
		t.Fatal(preview)
	}
	body := `{"action":"clean","token":"` + preview["token"].(string) + `"}`
	// Simulate a slow verification while a second tab reopens the widget.
	s.storageMu.Lock()
	job := s.storageJob.begin()
	s.storageJob.update("verifying", 0, 1234)
	if active := call(ctx, "", "", 202); active["id"] != job.ID || active["stage"] != "verifying" {
		t.Fatal(active)
	}
	call(ctx, "", body, 409)
	s.storageJob.update("deleting", 456, 1234)
	if active := call(ctx, "/status", "", 200); active["freed"] != float64(456) || active["id"] != job.ID {
		t.Fatal(active)
	}
	s.finishStorage(context.Canceled)
	wait := func(id any, want string) map[string]any {
		t.Helper()
		for until := time.Now().Add(10 * time.Second); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
			p := call(ctx, "/status", "", 200)
			if p["id"] != id {
				t.Fatal(p)
			}
			if p["status"] == want {
				return p
			}
			if p["status"] != "running" {
				t.Fatal(p)
			}
		}
		t.Fatal("job timed out")
		return nil
	}
	request, cancel := context.WithCancel(ctx)
	started := call(request, "", body, 202)
	cancel()
	if started["status"] != "running" || started["id"] == "" {
		t.Fatal(started)
	}
	done := wait(started["id"], "done")
	if done["freed"] != preview["reclaimable"] || done["total"] != done["freed"] {
		t.Fatal(done)
	}
	after := call(ctx, "", "", 200)
	var message string
	if err = st.DB().QueryRow(`SELECT message FROM events WHERE kind='storage' AND severity='ok' ORDER BY id DESC LIMIT 1`).Scan(&message); err != nil || !strings.Contains(message, "МБ") {
		t.Fatal(message, err)
	}
	if storageAmount(2332290000) != "2,33 ГБ" {
		t.Fatal("wrong disk units")
	}
	if after["last_bytes"] != done["freed"] || after["token"] != "" {
		t.Fatal(after)
	}
	if _, err = panelupdate.VerifySnapshot(spec.Dir); err != nil {
		t.Fatal(err)
	}
	retry := call(ctx, "", body, 202)
	failed := wait(retry["id"], "error")
	if failed["error"] == "" || failed["freed"] != float64(0) {
		t.Fatal(failed)
	}
}
