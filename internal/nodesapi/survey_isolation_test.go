package nodesapi

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/store"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A failed SSH connection must not trigger the old apply/restore path.
func TestSurveyIsolation(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.UpsertNode(store.Node{ID: "isolated", Host: "127.0.0.1", Port: 443, Tunnel: "ws-tls", TunnelCfg: `{"sni":"localhost"}`, Enabled: true, Health: "up"}); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "ssh"), []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	a := New(st)
	a.XrayAvailable = func() bool { return false }
	w := httptest.NewRecorder()
	a.SurveyStart(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"id":"isolated"}`)))
	if w.Code != 200 {
		t.Fatalf("diagnostics depend on production Xray: %d %s", w.Code, w.Body.String())
	}
	for end := time.Now().Add(10 * time.Second); SurveyRunning("isolated"); time.Sleep(time.Millisecond * 10) {
		if time.Now().After(end) {
			t.Fatal("stuck")
		}
	}
	w = httptest.NewRecorder()
	a.SurveyStatus(w, httptest.NewRequest("GET", "/?id=isolated", nil))
	var d struct {
		Isolated, Done bool
		Best           string
		Results        []struct {
			OK, Skipped bool
			Error       string
		}
	}
	if err = json.Unmarshal(w.Body.Bytes(), &d); err != nil || !d.Isolated || !d.Done || d.Best != "" || len(d.Results) != 5 || !d.Results[4].Skipped {
		t.Fatal(w.Body.String())
	}
	for _, r := range d.Results {
		if r.OK || r.Error == "" {
			t.Fatal(r)
		}
	}
	var n int
	if err = st.DB().QueryRow(`SELECT count(*) FROM nodes WHERE id='isolated' AND tunnel='ws-tls' AND tunnel_cfg='{"sni":"localhost"}' AND port=443`).Scan(&n); err != nil || n != 1 {
		t.Fatal("live configuration changed", err)
	}
}
