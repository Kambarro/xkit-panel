package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestRenewalInstallerChoice(t *testing.T) {
	raw, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	_, block, ok := strings.Cut(src, "# TLS renewal: verified panel\n")
	if !ok {
		t.Fatal("no TLS renewal validation at installation")
	}
	block, _, ok = strings.Cut(block, "# TLS renewal: end")
	if !ok || strings.Index(src, block) < strings.Index(src, "# === запуск ===") || strings.Index(src, block) > strings.Index(src, `"$DEV_PANEL" --finish-dev-install`) {
		t.Fatal("unsafe timing")
	}
	for _, tc := range []struct{ name, env, want string }{
		{"new", "XKIT_NEW_LINEAGE=1", "./candidate --repair-tls-renewal --confirm lab.example"},
		{"reused", "XKIT_NEW_LINEAGE=0", "./candidate --check-tls-renewal"},
		{"main", "XKIT_NEW_LINEAGE=1 DEV_PANEL=", "./xkit-panel --repair-tls-renewal --confirm lab.example"},
		{"old-main", "XKIT_NEW_LINEAGE=1 DEV_PANEL= OLD=1", ""},
		{"old-main-reuse", "DEV_PANEL= OLD=1", ""},
		{"unverified", "XKIT_NEW_LINEAGE=1 PANEL_VERIFIED=0", ""},
		{"ip", "CERT_DIR=/etc/xkit-panel/tls DOMAIN=192.0.2.1", ""},
		{"staging-error", "XKIT_NEW_LINEAGE=1 FAIL=1", "./candidate --repair-tls-renewal --confirm lab.example"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := t.TempDir()
			for _, file := range []string{"candidate", "xkit-panel"} {
				if e := os.WriteFile(d+"/"+file, []byte(`#!/bin/sh
if [ "$1" = --help ]; then
  if [ "$OLD" = 0 ]; then echo 'xkit-panel --check-tls-renewal'; echo 'xkit-panel --repair-tls-renewal --confirm';fi
  exit 0
fi
echo "$0 $*" >> trace
exit ${FAIL:-0}
`), 0700); e != nil {
					t.Fatal(e)
				}
			}
			c := exec.Command("bash", "-euc", `INSTALL_DIR=. DEV_PANEL=./candidate PANEL_VERIFIED=1 CERT_DIR=/etc/letsencrypt/live/lab.example DOMAIN=lab.example XKIT_NEW_LINEAGE=0
export FAIL=0 OLD=0
`+tc.env+"\n"+block+`echo status=$TLS_RENEWAL_FAILED`)
			c.Dir = d
			c.Env = []string{"PATH=/usr/bin:/bin"}
			out, e := c.CombinedOutput()
			got, _ := os.ReadFile(d + "/trace")
			if strings.HasPrefix(tc.name, "old-main") && !strings.Contains(string(out), "не поддерживает") {
				t.Error("no warning for previous MAIN")
			}
			if e != nil || strings.TrimSpace(string(got)) != tc.want || strings.Contains(string(out), "status=1") != (tc.name == "staging-error") {
				t.Fatalf("unexpected renewal call %q %v %s", got, e, out)
			}
		})
	}
}

func TestInstallFinalGate(t *testing.T) {
	raw, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, gate, found := strings.Cut(string(raw), "# HTTPS through REALITY: end\n")
	if !found || !strings.Contains(gate, `"$DEV_PANEL" --finish-dev-install`) {
		t.Fatal("missing final verification before DEV transition")
	}
	_, tail, ok := strings.Cut(string(raw), "TMP=$(mktemp -d)\n")
	cleanup, _, end := strings.Cut(tail, "# === проверка комплектов")
	if !ok || !end || !strings.Contains(cleanup, " EXIT") {
		t.Fatal("missing installer cleanup")
	}
	for _, tc := range []struct{ name, env, reason string }{
		{"ready", "", ""},
		{"web", "VERIFY_FAIL=1", "проверку"},
		{"main-web", "VERIFY_FAIL=1 DEV_PANEL=", "проверку"},
		{"bootstrap", "CREDS_READY=0", "bootstrap"},
		{"ssh", "F2B_FAILED=1", "Fail2ban"},
		{"new-lineage", "XKIT_NEW_LINEAGE=1 TLS_RENEWAL_FAILED=1", "продление TLS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := exec.Command("bash", "-euc", "TMP=./work\n"+cleanup+`
finish() { [[ $1 == --finish-dev-install ]]; echo transitioned; }
DEV_PANEL=finish DEV_MAIN=v1 DEV_TAG=v2 CREDS_READY=1 VERIFY_FAIL=0 TLS_RENEWAL_FAILED=0
DATA_DIR=. DOMAIN=lab.invalid SECRET=fixture-private SSH_ACCESS=verified-ssh-access XRAY_VER=test
`+tc.env+"\n"+gate)
			c.Dir = t.TempDir()
			c.Env = []string{"PATH=/usr/bin:/bin"}
			out, err := c.CombinedOutput()
			s := string(out)
			want := tc.reason == ""
			if (err == nil) != want || strings.Contains(s, "transitioned") != want || strings.Contains(s, "fixture-private") != want ||
				strings.Count(s, "verified-ssh-access") != 1 || !strings.Contains(s, tc.reason) {
				t.Fatalf("unsafe or unclear final status: %v %s", err, s)
			}
		})
	}
}
