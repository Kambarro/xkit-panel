package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

func TestLocalHealthIncludesExactBuildIdentity(t *testing.T) {
	old := panelupdate.CurrentBuild()
	defer panelupdate.SetCurrentBuild(old)
	panelupdate.SetCurrentBuild(panelupdate.BuildInfo{Version: "2.0.0-dev.1", Channel: "dev", Commit: "fixture-commit"})
	srv := NewServer(testStoreAPI(t), nil, "2.0.0-dev.1", "test.local")
	req := httptest.NewRequest("GET", "/api/health", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	srv.LocalHealthHandler().ServeHTTP(w, req)
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["channel"] != "dev" || got["commit"] != "fixture-commit" {
		t.Fatalf("worker cannot confirm exact restarted build: %v", got)
	}
}
