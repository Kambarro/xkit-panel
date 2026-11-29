package api

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestTunnelCheckTCPOnlyIsNotHealthy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close() // TCP доступен, TLS handshake не проходит
		}
	}()

	binDir := t.TempDir()
	sshStub := "#!/bin/sh\ncase \"$*\" in\n  *'systemctl is-active xray'*) echo active ;;\n  *'ss -tln'*) echo LISTEN ;;\n  *) echo OK ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(binDir, "ssh"), []byte(sshStub), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir)
	st := testStoreAPI(t)
	port := ln.Addr().(*net.TCPAddr).Port
	if err := st.UpsertNode(store.Node{ID: "node-tcp-only", Host: "127.0.0.1", Port: port, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(st, nil, "test", "test.local")
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/test-tunnel", strings.NewReader(`{"id":"node-tcp-only"}`))
	rec := httptest.NewRecorder()
	srv.testTunnel(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var response struct {
		OK     bool `json:"ok"`
		Checks []struct {
			Name string `json:"name"`
			OK   bool   `json:"ok"`
			Msg  string `json:"msg"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.OK {
		t.Fatal("TCP-only нода ложно признана исправной при failed TLS")
	}
	var tunnelFound bool
	for _, check := range response.Checks {
		if check.Name == "tunnel" {
			tunnelFound = true
			if check.OK {
				t.Fatal("строка tunnel ложно успешна при failed TLS")
			}
			if !strings.Contains(check.Msg, "TLS не прошёл") {
				t.Fatalf("потеряна причина деградации: %s", check.Msg)
			}
		}
	}
	if !tunnelFound {
		t.Fatal("проверка tunnel отсутствует")
	}
}
