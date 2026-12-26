package api

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/backup"
	"github.com/kambarro/xkit-panel/internal/store"
	"mime/multipart"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestProtectedRestoreLocalAndUploaded(t *testing.T) {
	resetRestoreState()
	t.Cleanup(resetRestoreState)
	dir := t.TempDir()
	p := filepath.Join(dir, "panel.db")
	t.Setenv("XKIT_DB", p)
	db, e := store.Open(p)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	srv := NewServer(db, nil, "test", "example.test")
	m := backup.NewManager(db, dir, p)
	srv.SetBackupManager(m, dir)
	db.SetSetting("expert_mode", "1")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(dir+"/tunnel.env", []byte("TUNNEL_UUID=test"), 0600))
	must(os.WriteFile(dir+"/core", []byte(`{"inbounds":[{"tag":"api"}],"outbounds":[]}`), 0600))
	m.SetRuntime("test", "example.test", dir+"/core")
	pass := strings.Repeat("sample", 3)
	must(backup.Configure(m, db, map[string]string{"backup_encrypt": "1", "password": pass, "repeat": pass}))
	name, e := m.Create(context.Background())
	must(e)
	raw, e := os.ReadFile(name)
	must(e)
	analyze := func(secret string, local bool) (int, map[string]any) {
		var b bytes.Buffer
		form := multipart.NewWriter(&b)
		if local {
			must(form.WriteField("local", filepath.Base(name)))
		} else {
			fw, err := form.CreateFormFile("archive", "renamed.tar.gz")
			must(err)
			_, err = fw.Write(raw)
			must(err)
		}
		must(form.WriteField("password", secret))
		must(form.Close())
		req := httptest.NewRequest("POST", "/api/restore/analyze", &b)
		req.Header.Set("Content-Type", form.FormDataContentType())
		rec := httptest.NewRecorder()
		srv.Router().ServeHTTP(rec, req)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		if strings.Contains(rec.Body.String(), pass) {
			t.Fatal("password echoed")
		}
		return rec.Code, out
	}
	for _, trial := range []string{"", "wrong"} {
		code, out := analyze(trial, false)
		if code != 422 || out["password_required"] != true || len(pending) > 0 {
			t.Fatal("expected safe password prompt", code)
		}
	}
	for _, local := range []bool{false, true} {
		code, out := analyze(pass, local)
		if code != 200 || out["ready"] != true || out["encrypted"] != true || out["archive_path"] == nil {
			t.Fatal("valid encrypted archive refused", code)
		}
		pa := pending[out["archive_path"].(string)]
		// systemd-run starts a separate process, not an inherited descriptor.
		if err := exec.Command("gzip", "-t", pa.path).Run(); err != nil {
			t.Fatal(err)
		}
		if _, e = os.Stat(pa.path); e != nil {
			t.Fatal(e)
		}
	}
}
func TestRecheckDropsStaleReceipt(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "panel.db")
	t.Setenv("XKIT_DB", db)
	s, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	m := backup.NewManager(s, dir, db)
	srv := NewServer(s, nil, "test", "example.test")
	srv.SetBackupManager(m, dir)
	path, err := m.Create(t.Context())
	if err != nil || m.LastVerified() == 0 {
		t.Fatal("missing prior receipt", err)
	}
	var b bytes.Buffer
	form := multipart.NewWriter(&b)
	form.WriteField("local", filepath.Base(path))
	form.WriteField("verify", "1")
	form.Close()
	req := httptest.NewRequest("POST", "/api/restore/analyze", &b)
	req.Header.Set("Content-Type", form.FormDataContentType())
	rec := httptest.NewRecorder()
	srv.restoreAnalyze(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ready":false`) {
		t.Fatal("incomplete archive should fail preflight", rec.Code)
	}
	if m.LastVerified() != 0 {
		t.Fatal("rejected archive still verified")
	}
}
func TestBackupOwnerOnly(t *testing.T) {
	srv, owner := newAPITestServer(t)
	srv.SetBackupManager(backup.NewManager(srv.store, t.TempDir(), "unused"), t.TempDir())
	for _, path := range []string{"/api/backup/settings", "/api/backup/create", "/api/restore/analyze", "/api/restore/apply"} {
		for _, kind := range []string{"bearer", "foreign"} {
			r := httptest.NewRequest("POST", path, strings.NewReader("{}"))
			owner(r)
			r.Header.Set("Content-Type", "application/json")
			if kind == "bearer" {
				r.Header.Set("Authorization", "Bearer placeholder")
			} else {
				r.Header.Set("Origin", "https://other.invalid")
			}
			w := httptest.NewRecorder()
			srv.Router().ServeHTTP(w, r)
			if w.Code != 403 {
				t.Fatalf("%s %s: %d", path, kind, w.Code)
			}
		}
	}
}
func TestBackupOwnerSnapshot(t *testing.T) {
	srv, owner := newAPITestServer(t)
	d := t.TempDir()
	srv.SetBackupManager(backup.NewManager(srv.store, d, "unused"), d)
	if err := srv.store.SetSetting("tg_admin", "111"); err != nil {
		t.Fatal(err)
	}
	rec := serveAdmin(t, srv, "GET", snapshotURL("backup"), "", owner)
	var resp struct{ Results []snapshotResult }
	if json.Unmarshal(rec.Body.Bytes(), &resp) != nil || len(resp.Results) != 1 || resp.Results[0].Status != 200 || !strings.Contains(rec.Body.String(), `"tg_admin":"111"`) {
		t.Fatal("authorized backup item lost")
	}
}
