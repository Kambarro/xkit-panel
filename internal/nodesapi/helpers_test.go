package nodesapi

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestTLSCertScriptChecksNginxPlugin(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want string
		fail bool
	}{
		{"existing", "", false},
		{"partial", "", true},
		{"ready", "plugins issue", false},
		{"missing", "plugins update install plugins issue", false},
		{"broken", "plugins update install plugins", true},
		{"apt-fail", "plugins update install", true},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			dir := t.TempDir()
			if tc.mode == "partial" {
				if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), []byte("old"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.mode == "existing" {
				for _, f := range []string{"privkey.pem", "fullchain.pem"} {
					if err := os.WriteFile(filepath.Join(dir, f), []byte("old"), 0600); err != nil {
						t.Fatal(err)
					}
				}
			}
			for bin, script := range map[string]string{
				"certbot": `case "$1" in
plugins) echo plugins >> trace; echo '* nginx-other'; if [ "$MODE" = ready ] || [ -f plugin ]; then echo '* nginx'; fi;;
certonly) [ "$2" = --nginx ] || exit 3; echo issue >> trace; echo new > fullchain.pem; echo new > privkey.pem;;
*) exit 4;; esac`,
				"apt-get": `echo "$1" >> trace
if [ "$1" = install ]; then
  case "$*" in *python3-certbot-nginx*) ;; *) exit 5;; esac
  [ "$MODE" != apt-fail ] || exit 1
  if [ "$MODE" != broken ]; then : > plugin; fi
fi`,
			} {
				if err := os.WriteFile(filepath.Join(dir, bin), []byte("#!/bin/sh\n"+script), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink("/usr/bin/grep", filepath.Join(dir, "grep")); err != nil {
				t.Fatal(err)
			}
			script := strings.ReplaceAll(TLSCertScript("node.example"), "/etc/letsencrypt/live/$domain/", "./")
			cmd := exec.Command("/bin/sh", "-c", script)
			cmd.Dir = dir
			cmd.Env = []string{"MODE=" + tc.mode, "PATH=" + dir}
			out, err := cmd.CombinedOutput()
			trace, _ := os.ReadFile(filepath.Join(dir, "trace"))
			if (err != nil) != tc.fail || strings.Contains(string(out), "TLS_CERT_OK") == tc.fail || strings.Join(strings.Fields(string(trace)), " ") != tc.want {
				t.Fatalf("trace=%q output=%q err=%v", trace, out, err)
			}
		})
	}
}
