package nodesapi_test

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/api"
	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

// A path job takes the API apply slot, not the node maintenance lock.
func TestSurveyExcludesApply(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const id = "survey-apply"
	n := store.Node{ID: id, Host: "192.0.2.2", Port: 8443, Tunnel: "ws-tls", TunnelCfg: `{"sni":"site.example.org"}`, Enabled: true, Health: "down"}
	if err = st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	gate := filepath.Join(dir, "gate")
	t.Setenv("GATE", gate)
	if err = os.WriteFile(filepath.Join(dir, "ssh"), []byte(`#!/bin/sh
while [ ! -f "$GATE" ]; do /bin/sleep .02; done
exit 255
`), 0700); err != nil {
		t.Fatal(err)
	}
	s := api.NewServer(st, nil, "test", "example.org")
	s.SetController(&balancer.Controller{})
	router := s.Router()
	request := func(method, path, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(method, "/api/nodes/"+path, strings.NewReader(body)))
		return w
	}
	post := func(path, body string, want int) {
		t.Helper()
		if w := request("POST", path, body); w.Code != want {
			t.Errorf("%s: want %d, got %d %s", path, want, w.Code, w.Body.String())
		}
	}
	finish := func() {
		t.Helper()
		if err := os.WriteFile(gate, nil, 0600); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			w := request("GET", "apply-status?id="+id, "")
			var state struct{ Status string }
			if json.Unmarshal(w.Body.Bytes(), &state) != nil || state.Status == "" {
				t.Fatal(w.Body.String())
			}
			if state.Status != "pending" && !nodesapi.SurveyRunning(id) {
				return
			}
		}
		t.Fatal("job not released")
	}
	const body = `{"id":"survey-apply"}`
	post("path", `{"id":"survey-apply","mode":"ipv6"}`, 202)
	post("survey", body, 409)
	finish()
	if err := os.Remove(gate); err != nil {
		t.Fatal(err)
	}
	post("survey", body, 200)
	post("path", `{"id":"survey-apply","mode":"legacy"}`, 409)
	post("transport", `{"id":"survey-apply","transport":"ws-tls"}`, 409)
	finish()
}
