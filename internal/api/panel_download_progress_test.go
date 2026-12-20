package api

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

func progressStatus(t *testing.T, s *Server) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	s.panelUpdateStatus(w, httptest.NewRequest("GET", "/api/system/panel-update/status", nil))
	return panelUpdateResponse(t, w)
}

// Only replace GitHub URLs; keep the real curl flags, files and retry policy.
func localPanelCurl(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	curl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	t.Setenv("LOCAL_PANEL", srv.URL)
	t.Setenv("REAL_CURL", curl)
	t.Setenv("NO_PROXY", "127.0.0.1")
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if err := os.WriteFile(dir+"/curl", []byte(`#!/bin/bash
url=${!#}
exec "$REAL_CURL" -q "${@:1:$#-1}" "$LOCAL_PANEL/${url##*/}"
`), 0700); err != nil {
		t.Fatal(err)
	}
}

func TestPanelProgressSlow(t *testing.T) {
	start, finish, verify := make(chan struct{}), make(chan struct{}), make(chan struct{})
	localPanelCurl(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS":
			<-verify
		case "/SHA256SUMS.sig":
			w.Write([]byte("invalid"))
		case "/file":
			<-start
			w.Header().Set("Content-Length", "65536")
			w.Write(make([]byte, 32768))
			w.(http.Flusher).Flush()
			<-finish
			w.Write(make([]byte, 32768))
		default:
			http.Redirect(w, r, "/file", http.StatusFound)
		}
	})
	s := &Server{version: "7.0.0"}
	w := httptest.NewRecorder()
	s.panelUpdateApply(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"tag":"9.9.9"}`)))
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	time.Sleep(1100 * time.Millisecond)
	if m := progressStatus(t, s); m["phase"] != "connecting" || m["idle_seconds"] != float64(1) || m["downloaded_bytes"] != float64(0) {
		t.Error(m)
	}
	close(start)
	time.Sleep(600 * time.Millisecond)
	if m := progressStatus(t, s); m["phase"] != "downloading" || m["downloaded_bytes"] != float64(32768) || m["total_bytes"] != float64(65536) || m["bytes_per_sec"].(float64) <= 0 {
		t.Error(m)
	}
	time.Sleep(2200 * time.Millisecond)
	if m := progressStatus(t, s); m["bytes_per_sec"] != float64(0) || m["idle_seconds"].(float64) < 2 {
		t.Error(m)
	}
	close(finish)
	time.Sleep(300 * time.Millisecond)
	if m := progressStatus(t, s); m["phase"] != "verifying" || m["status"] != "downloading" || m["downloaded_bytes"] != float64(65536) {
		t.Error(m)
	}
	close(verify)
	waitPanelUpdateStatus(t, s, "error")
	if m := progressStatus(t, s); !strings.Contains(m["error"].(string), "подпись") || m["phase"] != "" {
		t.Error(m)
	}
}

func TestPanelProgressResume(t *testing.T) {
	localPanelCurl(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/SHA") {
			return
		}
		if r.Header.Get("Range") != "bytes=4096-" {
			t.Error("missing Range")
		}
		w.Header().Set("Content-Range", "bytes 4096-8191/8192")
		w.Header().Set("Content-Length", "4096")
		w.WriteHeader(206)
		w.Write(make([]byte, 4096))
	})
	path := t.TempDir() + "/panel"
	if err := os.WriteFile(path, make([]byte, 4096), 0600); err != nil {
		t.Fatal(err)
	}
	s := new(Server)
	s.panelUpdate.Status = "downloading"
	if err := s.downloadPanelRelease("v9.9.9", "panel", path); err == nil || !strings.Contains(err.Error(), "подпись") {
		t.Fatal(err)
	}
	if m := progressStatus(t, s); m["total_bytes"] != float64(8192) || m["downloaded_bytes"] != float64(8192) {
		t.Error(m)
	}
}

func TestPanelProgressUntrustedHeaders(t *testing.T) {
	for _, hdr := range []string{
		"206 Partial Content\r\nContent-Range: bytes 8-7/20",
		"206 Partial Content\r\nContent-Range: bytes 0-7/8\r\nContent-Length: 3",
		"206 Partial Content\r\nContent-Range: bytes 2-7/*",
		"206 Partial Content\r\nContent-Length: 3",
		"200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 10",
		"200 OK\r\nContent-Length: 10\r\nContent-Length: 11",
		"200 OK\r\nContent-Range: bytes 0-4/10\r\nContent-Length: 5",
		"503 Busy\r\nContent-Length: 10",
		"200 OK\r\nmalformed",
	} {
		s := new(Server)
		s.panelHeaders(strings.NewReader("HTTP/2 200\r\nContent-Length: 42\r\n\r\nHTTP/2 " + hdr + "\r\n\r\n"))
		if got := s.panelUpdateSnapshot().progress.total; got != 0 {
			t.Errorf("%q: %d", hdr, got)
		}
	}
}

func TestPanelProgressRetryChunked(t *testing.T) {
	var calls atomic.Int32
	localPanelCurl(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/SHA") {
			return
		}
		w.Header().Set("Set-Cookie", "private-cookie")
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Length", "65536")
			w.Write(make([]byte, 8192))
			return
		}
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		w.Write(make([]byte, 16384))
	})
	s := new(Server)
	s.panelUpdate.Status = "downloading"
	err := s.downloadPanelRelease("v9.9.9", "panel", t.TempDir()+"/panel")
	if err == nil || !strings.Contains(err.Error(), "подпись") || strings.Contains(err.Error(), "private-cookie") || calls.Load() != 2 {
		t.Fatal(err, calls.Load())
	}
	if m := progressStatus(t, s); m["total_bytes"] != float64(0) || m["downloaded_bytes"] != float64(16384) {
		t.Error(m)
	}
}

func TestPanelProgressBuild(t *testing.T) {
	s := new(Server)
	s.panelUpdate.Status = "downloading"
	old, inspect := panelUpdateDownload, panelUpdateInspect
	defer func() { panelUpdateDownload, panelUpdateInspect = old, inspect }()
	panelUpdateDownload = func(_, _, path string) error { return os.WriteFile(path, fakePanelELF(), 0600) }
	panelUpdateInspect = func(_, _, _ string) (panelupdate.BuildInfo, error) {
		if m := progressStatus(t, s); m["phase"] != "verifying" || m["status"] != "downloading" {
			t.Error(m)
		}
		return panelupdate.BuildInfo{}, nil
	}
	s.panelUpdateFetch("9.9.9", "xkit-panel-linux-64")
	st := s.panelUpdateSnapshot()
	if st.Status != "ready" {
		t.Fatal(st.Err)
	}
	os.Remove(st.BinPath)
	os.Remove(filepath.Dir(st.BinPath))
}

func TestPanelProgressSignedRelease(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "test-key")
	sums := filepath.Join(dir, "SHA256SUMS")
	asset := "xkit-panel-linux-64"
	data := fakePanelELF()
	if err := os.WriteFile(sums, []byte(fmt.Sprintf("%x  %s\n", sha256.Sum256(data), asset)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).Run(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := exec.Command("ssh-keygen", "-Y", "sign", "-f", key, "-n", "xkit-release", sums).Run(); err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	old := allowedSigners
	defer func() { allowedSigners = old }()
	allowedSigners = "xkit-release " + string(pub)
	stubPanelUpdateInspect(t)
	var corrupt atomic.Bool
	localPanelCurl(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/SHA256SUMS", "/SHA256SUMS.sig":
			http.ServeFile(w, r, filepath.Join(dir, r.URL.Path))
		default:
			w.Write(data)
			if corrupt.Load() {
				w.Write([]byte("extra"))
			}
		}
	})
	for _, bad := range []bool{false, true} {
		corrupt.Store(bad)
		s := new(Server)
		s.panelUpdate.Status = "downloading"
		s.panelUpdateFetch("9.9.9", asset)
		st := s.panelUpdateSnapshot()
		if bad {
			if st.Status != "error" || !strings.Contains(st.Err, "SHA-256") {
				t.Fatal(st.Status, st.Err)
			}
			continue
		}
		if st.Status != "ready" || st.SHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) {
			t.Fatal(st.Status, st.Err)
		}
		os.Remove(st.BinPath)
		os.Remove(filepath.Dir(st.BinPath))
	}
}
