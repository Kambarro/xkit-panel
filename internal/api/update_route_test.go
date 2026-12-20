package api

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

func routePOST(s *Server, install bool, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/system/panel-update", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if install {
		s.panelUpdateInstall(w, r)
	} else {
		s.panelUpdateApply(w, r)
	}
	return w
}

func TestUpdateRoutePinsCheckpoint(t *testing.T) {
	isolateRestoreLock(t)
	s := NewServer(testStoreAPI(t), nil, "2.1.0-dev.1", "test.local")
	prior, job := panelUpdateDownload, panelUpdateJobStart
	t.Cleanup(func() { panelUpdateDownload = prior; panelUpdateJobStart = job })
	stubPanelUpdateInspect(t)
	var fetched string
	panelUpdateDownload = func(tag, asset, path string) error { fetched = tag; return os.WriteFile(path, fakePanelELF(), 0600) }
	calls := 0
	panelUpdateJobStart = func(_ *Server, state panelUpdateState) (string, error) {
		calls++
		if state.Version != "2.1.0" || state.Channel != "main" {
			t.Error("skipped checkpoint")
		}
		return "panel-12345", nil
	}
	const body = `{"channel":"dev","tag":"2.1.1-dev.1"}`
	w := routePOST(s, false, body)
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	waitPanelUpdateStatus(t, s, "ready")
	if fetched != "v2.1.0" {
		t.Fatalf("fetched %s, expected mandatory MAIN", fetched)
	}
	var got struct {
		Version, Channel string
		Route            struct {
			ID, Target, Channel string
			Steps               []string
		}
	}
	if e := json.Unmarshal(w.Body.Bytes(), &got); e != nil || got.Version != "2.1.0" || got.Channel != "main" || got.Route.Target != "2.1.1-dev.1" || got.Route.Channel != "dev" || got.Route.ID == "" || strings.Join(got.Route.Steps, ",") != "2.1.0,2.1.1-dev.1" {
		t.Fatal(w.Body, e)
	}
	if w = routePOST(s, false, body); !strings.Contains(w.Body.String(), got.Route.ID) {
		t.Fatal("lost idempotency", w.Body)
	}
	// A new explicit selection may replace a ready file, but cannot reuse a
	// different destination's approval even if the required step is the same.
	staleID := got.Route.ID
	w = routePOST(s, false, `{"tag":"2.1.3"}`)
	if w.Code != 200 {
		t.Fatal(w.Body)
	}
	waitPanelUpdateStatus(t, s, "ready")
	if e := json.Unmarshal(w.Body.Bytes(), &got); e != nil || got.Route.Target != "2.1.3" || got.Route.ID == staleID || got.Route.ID == "" {
		t.Fatal("wrong new selection", w.Body)
	}
	if w = routePOST(s, true, fmt.Sprintf(`{"route_id":%q,"version":"2.1.0","channel":"main"}`, staleID)); w.Code != 409 || calls != 0 {
		t.Fatal("accepted old route")
	}
	for _, bad := range []string{"", `{}`, `{"route_id":"other","version":"2.1.0","channel":"main"}`, fmt.Sprintf(`{"route_id":%q,"version":"2.1.1-dev.1","channel":"dev"}`, got.Route.ID)} {
		w = routePOST(s, true, bad)
		if w.Code != 409 || calls != 0 || !json.Valid(w.Body.Bytes()) {
			t.Fatal("invalid install dispatched", w.Code, w.Body)
		}
	}
	accepted := fmt.Sprintf(`{"route_id":%q,"version":"2.1.0","channel":"main"}`, got.Route.ID)
	w = routePOST(s, true, accepted)
	if w.Code != 200 || calls != 1 || !strings.Contains(w.Body.String(), got.Route.ID) {
		t.Fatal(w.Code, w.Body, calls)
	}
	if w = routePOST(s, true, accepted); w.Code != 409 || calls != 1 {
		t.Fatal("duplicate job")
	}
}

func TestUpdateRouteWaitsForPrivateReceiptAndUnlock(t *testing.T) {
	isolateRestoreLock(t)
	const version, target, id = "2.1.0", "2.1.1-dev.1", "panel-12345"
	defer panelupdate.SetCurrentBuild(panelupdate.CurrentBuild())
	panelupdate.SetCurrentBuild(panelupdate.BuildInfo{Version: version, Channel: "main", Commit: "fixture"})
	st, err := panelupdate.OpenPanelStore(restoreDBPath(), version)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := NewServer(st, nil, version, "test.local")
	base := filepath.Dir(restoreDBPath())
	s.SetRollbackPaths("", filepath.Join(base, "result.json"))
	dir := filepath.Join(base, "update-jobs", id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	sum, err := panelupdate.FileDigest("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	status := filepath.Join(dir, "status.json")
	plan, err := json.Marshal(panelupdate.JobPlan{ID: id, Channel: "main", Tag: version, RouteTarget: target,
		Candidate: filepath.Join(dir, "candidate"), StatusPath: status, SHA256: sum})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plan.json"), plan, 0600); err != nil {
		t.Fatal(err)
	}
	result := panelupdate.UpdateResult{JobID: id, Status: "applied", TargetVersion: version, Version: version, Channel: "main", Commit: "fixture"}
	if err := panelupdate.WriteUpdateResult(s.resultPath(), result); err != nil {
		t.Fatal(err)
	}
	check := func(query string, want any) {
		t.Helper()
		w := httptest.NewRecorder()
		s.panelUpdateResult(w, httptest.NewRequest("GET", "/api/system/panel-update/result"+query, nil))
		var got map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got["status"] != "applied" || got["job_id"] != id || got["continuation_ready"] != want {
			t.Fatalf("%s: want continuation_ready=%v, got %d %s", query, want, w.Code, w.Body)
		}
	}
	const query = "?continue_to=" + target + "&job_id=" + id
	check(query, false) // Global result alone cannot authorize a continuation.
	func() {
		unlock, err := panelUpdateAcquireLock()
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		if err := panelupdate.WriteUpdateResult(status, result); err != nil {
			t.Fatal(err)
		}
		check("", nil)
		check(query, false)
	}()
	check(query, true)
	check("?continue_to="+target, false)
	check("?continue_to="+target+"&job_id=panel-99999", false)
	check("?continue_to=2.1.3&job_id="+id, false)
	if err := st.SetSetting("panel_update_checkpoint:"+version, ""); err != nil {
		t.Fatal(err)
	}
	check(query, false)
}

func TestUpdateRouteRejectsStaleContinuation(t *testing.T) {
	isolateRestoreLock(t)
	s := NewServer(testStoreAPI(t), nil, "2.1.0", "test.local")
	s.SetRollbackPaths("", filepath.Join(t.TempDir(), "result.json"))
	if err := panelupdate.WriteUpdateResult(s.resultPath(), panelupdate.UpdateResult{Status: "applied", JobID: "panel-current", Version: "2.1.0", Channel: "main", Commit: "fixture"}); err != nil {
		t.Fatal(err)
	}
	prior := panelUpdateDownload
	t.Cleanup(func() { panelUpdateDownload = prior })
	panelUpdateDownload = func(string, string, string) error { return fmt.Errorf("unexpected fetch") }
	for _, id := range []string{"panel-old", "../panel-current", "panel-current"} {
		w := routePOST(s, false, fmt.Sprintf(`{"tag":"2.1.3","after_job_id":%q}`, id))
		if w.Code == 200 {
			waitPanelUpdateStatus(t, s, "error")
		}
		if w.Code != 409 || !json.Valid(w.Body.Bytes()) {
			t.Fatalf("unverified continuation: %d %s", w.Code, w.Body)
		}
	}
}