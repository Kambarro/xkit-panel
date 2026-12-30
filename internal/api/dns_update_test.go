package api

import (
	"net/http/httptest"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDNSUpdateAdmission(t *testing.T) {
	isolateRestoreLock(t)
	s := NewServer(testStoreAPI(t), nil, "2.1.4-dev.6", "test.local")
	registered := 0
	prior := panelUpdateJobStart
	t.Cleanup(func() { panelUpdateJobStart = prior })
	panelUpdateJobStart = func(*Server, panelUpdateState) (string, error) { registered++; return "job", nil }
	n := store.Node{ID: "a", Name: "One", Host: "example.invalid", Enabled: true, Health: store.HealthUnverified}
	if err := s.store.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	install := func(want int) {
		t.Helper()
		s.panelUpdate = panelUpdateState{Status: "ready", Version: "2.1.4", Channel: "main", SHA256: "test"}
		w := httptest.NewRecorder()
		s.panelUpdateInstall(w, httptest.NewRequest("POST", "/api/system/panel-update/install", nil))
		if w.Code != want {
			t.Errorf("status %d want %d", w.Code, want)
		}
	}
	install(409)
	if _, err := s.store.DB().Exec(`UPDATE nodes SET enabled=0 WHERE id='a'`); err != nil {
		t.Fatal(err)
	}
	if !s.store.DNSUpdateReady(t.Context()) {
		t.Fatal("disabled node is never probed again; cannot wait for recovery")
	}
	if _, err := s.store.DB().Exec(`UPDATE nodes SET health='alive' WHERE id='a'`); err != nil {
		t.Fatal(err)
	}
	const key = "exit_dns_decision_v1:a"
	if err := s.store.SetSetting(key, "unresolved"); err != nil {
		t.Fatal(err)
	}
	install(409)
	if _, err := s.store.DB().Exec(`DELETE FROM settings WHERE key=?`, key); err != nil {
		t.Fatal(err)
	}
	install(200)
	if registered != 1 {
		t.Errorf("launched %d workers", registered)
	}
}
