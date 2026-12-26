package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/nodesapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDoctorSharesSSHStatus(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "test", "example.invalid")
	n := store.Node{ID: "edge", Host: "node.example.org", SSHPort: 31234, Health: "down", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(`#!/bin/sh
case "$*" in *'test-input'*) exit 95;; *'-p 31234 '*'StrictHostKeyChecking=yes'*'sh -s') ;; *) exit 96;; esac
read -r line || exit 97
[ "$line" = 'test-input' ] || exit 98
exit "$SSH_RESULT"
`), 0700); err != nil {
		t.Fatal(err)
	}
	d := s.doctorAPI()
	if d.SSHNode == nil {
		t.Fatal("doctor not connected to SSH history")
	}
	for _, tc := range []struct{ code, status string }{{"0", "available"}, {"255", "unavailable"}} {
		t.Setenv("SSH_RESULT", tc.code)
		_, err := d.SSHNode(n, "test-input\n")
		if (err == nil) != (tc.code == "0") || s.sshHistory.For(n).Status != tc.status || s.getNode(n.ID).Health != "down" {
			t.Fatal("doctor SSH outcome or VPN changed", tc.status, err)
		}
	}
}

func TestSSHStatusIndependentOfVPN(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "test", "example.invalid")
	n := store.Node{ID: "managed", Host: "127.0.0.1", SSHPort: 31234, Port: 443, Tunnel: "hysteria2", Health: "down", Enabled: true}
	if err := st.UpsertNode(n); err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("TRACE", filepath.Join(bin, "calls"))
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(`#!/bin/sh
case "$*" in *'-p 31234 '*'StrictHostKeyChecking=yes'*) ;; *) exit 44;; esac
printf x >> "$TRACE"
exit "$SSH_RESULT"
`), 0700); err != nil {
		t.Fatal(err)
	}
	views := func(ssh, vpn string) {
		t.Helper()
		for _, path := range []string{"/api/nodes", "/api/dashboard"} {
			w := httptest.NewRecorder()
			r := httptest.NewRequest("GET", path, nil)
			var rows []map[string]any
			if path == "/api/nodes" {
				s.nodes(w, r)
				if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
					t.Fatal(err)
				}
			} else {
				s.dashboard(w, r)
				var v struct {
					Nodes []map[string]any `json:"nodes"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
					t.Fatal(err)
				}
				rows = v.Nodes
			}
			if len(rows) != 1 || rows[0]["health"] != vpn || rows[0]["ssh_status"] != ssh {
				t.Fatalf("%s: wanted SSH=%s VPN=%s", path, ssh, vpn)
			}
			ts, _ := rows[0]["ssh_checked_at"].(float64)
			if ssh != "unknown" && ts <= 0 {
				t.Fatal("missing last SSH observation")
			}
		}
	}
	views("unknown", "down")
	t.Setenv("SSH_RESULT", "0")
	if _, err := s.sshToNode(n.Host, "true"); err != nil {
		t.Fatal(err)
	}
	views("available", "down")
	t.Setenv("SSH_RESULT", "255")
	if _, err := s.sshToNode(n.Host, "true"); err == nil {
		t.Fatal("expected SSH failure")
	}
	views("unavailable", "down")
	if err := st.SetNodeHealth(n.ID, "alive", 0); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSH_RESULT", "255")
	check := func(want string) {
		t.Helper()
		w := httptest.NewRecorder()
		s.nodeCheck(w, httptest.NewRequest("GET", "/api/nodes/check?id=managed&full=1", nil))
		var v struct {
			SSH    string `json:"ssh_status"`
			At     int64  `json:"ssh_checked_at"`
			Checks []struct {
				Name string
				OK   bool
			}
		}
		if json.Unmarshal(w.Body.Bytes(), &v) != nil || v.SSH != want || v.At <= 0 {
			t.Fatal("manual check missing SSH outcome", v.SSH)
		}
		var vpn bool
		for _, c := range v.Checks {
			if c.Name == "Туннель" {
				vpn = c.OK
			}
		}
		if !vpn {
			t.Fatal("manual VPN result depended on SSH")
		}
	}
	// The actual tunnel endpoint differs from the SSH management address.
	s.cascadeChecks = &cascadeChecks{snapshot: func(context.Context) ([]byte, error) {
		return []byte(`{"outbounds":[{"tag":"managed","protocol":"hysteria","settings":{"address":"endpoint.invalid","port":443,"version":2},"streamSettings":{"network":"hysteria","security":"tls"}}]}`), nil
	}, matches: func(context.Context, string, map[string]any, bool) (bool, error) { return true, nil }, check: func(_ context.Context, ob map[string]any, _ int, _ nodesapi.CascadeAttempt, _ bool) (time.Duration, error) {
		if ob["settings"].(map[string]any)["address"] != "endpoint.invalid" {
			t.Fatal("used management host instead of VPN")
		}
		return time.Millisecond, nil
	}}
	check("unavailable")
	views("unavailable", "alive")
	t.Setenv("SSH_RESULT", "0")
	check("available")
	views("available", "alive")
	if _, err := st.DB().Exec(`UPDATE nodes SET ssh_port=31000 WHERE id=?`, n.ID); err != nil {
		t.Fatal(err)
	}
	views("unknown", "alive")
	if b, err := os.ReadFile(os.Getenv("TRACE")); err != nil || string(b) != "xxxx" {
		t.Fatal("unexpected SSH polling", len(b), err)
	}
}
