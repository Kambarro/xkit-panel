package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestParseNodeHostSSHPort(t *testing.T) {
	tests := []struct {
		in, host string
		port     int
	}{
		{"node.example", "node.example", 22},
		{"1.2.3.4:2222", "1.2.3.4", 2222},
		{"node.example:65535", "node.example", 65535},
		{"[2001:db8::1]:2222", "2001:db8::1", 2222},
		{"[2001:db8::1]", "2001:db8::1", 22},
		{"2001:db8::1", "2001:db8::1", 22},
	}
	for _, tt := range tests {
		host, port, err := parseNodeHostSSHPort(tt.in)
		if err != nil || host != tt.host || port != tt.port {
			t.Errorf("parse %q = %q, %d, %v; want %q, %d", tt.in, host, port, err, tt.host, tt.port)
		}
	}
}

func TestParseNodeHostSSHPortRejectsInvalid(t *testing.T) {
	for _, in := range []string{":22", "host:", "host:ssh", "host:0", "host:65536", "[2001:db8::1]:0"} {
		if _, _, err := parseNodeHostSSHPort(in); err == nil {
			t.Errorf("parse %q succeeded", in)
		}
	}
}

func TestNodeFirewallScriptUsesActualSSHPort(t *testing.T) {
	script := nodeFirewallScript(2222, 443, "tcp")
	if !strings.Contains(script, "ufw allow 2222/tcp") {
		t.Fatalf("firewall does not open SSH port: %s", script)
	}
	if strings.Contains(script, "ufw allow 22/tcp") {
		t.Fatalf("firewall still hardcodes port 22: %s", script)
	}
	cmd := exec.Command("bash", "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("bash -n: %v: %s", err, out)
	}
}

func TestSSHToNodeUsesStoredPort(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertNode(store.Node{ID: "n1", Host: "node.example", SSHPort: 2222, Enabled: true}); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	stub := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$SSH_ARGS_FILE\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(stub), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SSH_ARGS_FILE", argsFile)

	s := &Server{store: st}
	if _, err := s.sshToNode("node.example", "echo OK"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSpace(string(data)), "\n")
	found := false
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-p" && args[i+1] == "2222" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ssh args without stored port: %q", args)
	}
}

func TestAddNodeStoresCleanHostAndProvisionsOnSSHPort(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	stub := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$SSH_ARGS_FILE\"\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(stub), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("SSH_ARGS_FILE", argsFile)

	s := &Server{store: st}
	req := httptest.NewRequest(http.MethodPost, "/api/nodes/add", bytes.NewBufferString(`{"country":"NL","host":"node.example:2222","ssh_key":"/tmp/key"}`))
	rec := httptest.NewRecorder()
	s.addNode(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var response struct {
		Node store.Node `json:"node"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&response); err != nil {
		t.Fatal(err)
	}
	if response.Node.Host != "node.example" || response.Node.SSHPort != 2222 {
		t.Fatalf("stored host/port = %q/%d", response.Node.Host, response.Node.SSHPort)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		var health string
		if err := st.DB().QueryRow(`SELECT health FROM nodes WHERE id=?`, response.Node.ID).Scan(&health); err != nil {
			t.Fatal(err)
		}
		if health == "down" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("provision did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	data, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatal(err)
	}
	args := strings.Split(strings.TrimSpace(string(data)), "\n")
	for i, arg := range args {
		if arg == "-p" && i+1 < len(args) && args[i+1] == "2222" {
			return
		}
	}
	t.Fatalf("provision ssh args without port: %q", args)
}
