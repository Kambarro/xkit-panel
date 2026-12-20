package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestNodePathDeadlineWhileLocked(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	n := store.Node{ID: "path-deadline", Host: "192.0.2.1", Port: 443, Tunnel: "ws-tls", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	s := &Server{store: st, pathOps: &pathOperations{install: func(context.Context, string, map[string]any) error {
		t.Error("expired job installed a route")
		return nil
	}}}
	slot := s.pathSlot(n.ID)
	synctest.Test(t, func(t *testing.T) {
		slot.mu.Lock()
		defer slot.mu.Unlock()
		if !s.startNodePath(n, "legacy") {
			t.Fatal("not registered")
		}
		time.Sleep(55 * time.Second)
		synctest.Wait()
		status, msg, _, _ := applyJobStatus(n.ID)
		if status != "error" || msg == "" {
			t.Fatalf("after deadline: %s %q", status, msg)
		}
	})
	slot.mu.Lock()
	defer slot.mu.Unlock()
	_, msg, _, _ := applyJobStatus(n.ID)
	w := httptest.NewRecorder()
	s.nodePath(w, httptest.NewRequest("GET", "/?id="+n.ID, nil))
	var got struct {
		Running bool
		Error   string
	}
	if json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Running || got.Error != msg {
		t.Fatal(w.Body.String())
	}
	synctest.Test(t, func(t *testing.T) {
		if !s.startNodePath(n, "legacy") {
			t.Fatal("timed-out job blocked retry")
		}
		time.Sleep(55 * time.Second)
		synctest.Wait()
	})
}

func TestPathLockRechecksDeadline(t *testing.T) {
	slot := new(pathSlot)
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	if slot.lockContext(ctx) {
		t.Fatal("expired context acquired free slot")
	}
	if !slot.mu.TryLock() {
		t.Fatal("lock leaked")
	}
	slot.mu.Unlock()
}
