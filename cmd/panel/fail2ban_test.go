package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestFail2banStartup(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "InitFail2ban(") || !strings.Contains(string(b), "srv.StartDoctor(") {
		t.Fatal("startup must only use Doctor")
	}
}

func TestFail2banInstaller(t *testing.T) {
	b, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(b)
	block := func(marker string) string {
		_, tail, ok := strings.Cut(script, marker+"\n")
		if !ok {
			t.Fatal(marker)
		}
		body, _, ok := strings.Cut(tail, "\n\n")
		if !ok {
			t.Fatal(marker)
		}
		return body + "\n"
	}
	gate := block("# Fail2ban: preflight")
	apply := block("# Fail2ban: bootstrap")
	if strings.Index(script, gate) > strings.Index(script, "apt-get ") || strings.Index(script, apply) < strings.Index(script, "SSH_PORT=22") {
		t.Fatal("wrong phase")
	}
	for _, tc := range []struct{ name, pre, want string }{
		{"fresh", "true", "--bootstrap-fail2ban 31111\n"},
		{"fallback", "SSH_FALLBACK_22=1", "--bootstrap-fail2ban 31111,22\n"},
		{"restore", "RESTORE_ARCHIVE=backup", ""},
		{"repeat", "mkdir data; touch data/panel.db", ""},
		{"partial", "touch xkit-panel", ""},
		{"unverified", "PANEL_VERIFIED=0", ""},
		{"unit", "touch xkit-panel.service", ""},
		{"update", "set -- --upgrade", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cmd := exec.Command("bash", "-euc", `INSTALL_DIR=. DATA_DIR=data PANEL_VERIFIED=1 RESTORE_ARCHIVE= SSH_PORT=31111
 `+tc.pre+"\n"+strings.ReplaceAll(gate, "/etc/systemd/system/", "./")+`printf '#!/bin/sh\necho "$*"\n' >xkit-panel
 chmod +x xkit-panel
 mkdir -p data
 `+apply)
			cmd.Dir = dir
			out, e := cmd.CombinedOutput()
			if e != nil || string(out) != tc.want {
				t.Fatalf("%s: %v", out, e)
			}
		})
	}
}
