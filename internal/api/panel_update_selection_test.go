package api

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

)

func TestPanelSelectionCannotSilentlyUseDifferentBusyBuild(t *testing.T) {
	for _, phase := range []string{"downloading", "installing"} {
		t.Run(phase, func(t *testing.T) {
			srv := NewServer(testStoreAPI(t), nil, "1.0.0", "fixture.test")
			srv.panelUpdate = panelUpdateState{Status: phase, Version: "1.1.0", Channel: "main"}
			w := httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/api/system/panel-update", strings.NewReader(`{"channel":"dev","tag":"2.0.0-dev.1"}`))
			srv.panelUpdateApply(w, req)
			if w.Code != 409 {
				t.Fatalf("different selection silently reused busy build: HTTP%d %s", w.Code, w.Body.String())
			}
			if got := srv.panelUpdateSnapshot(); got.Version != "1.1.0" || got.Channel != "main" {
				t.Fatalf("active job changed: %+v", got)
			}
		})
	}
}

func TestPanelSelectionReplacesOnlyUninstalledReadyArtifact(t *testing.T) {
	old := panelUpdateDownload
	defer func() { panelUpdateDownload = old }()
	panelUpdateDownload = func(tag, asset, path string) error { return errors.New("fixture download rejected") }
	srv := NewServer(testStoreAPI(t), nil, "1.0.0", "fixture.test")
	srv.panelUpdate = panelUpdateState{Status: "ready", Version: "1.1.0", Channel: "main"}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/system/panel-update", strings.NewReader(`{"channel":"dev","tag":"2.0.0-dev.1"}`))
	srv.panelUpdateApply(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"version":"2.0.0-dev.1"`) {
		t.Fatalf("selected build was replaced by old ready build: HTTP%d %s", w.Code, w.Body.String())
	}
	waitPanelUpdateStatus(t, srv, "error")
}