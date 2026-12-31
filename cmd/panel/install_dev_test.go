package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Exercise the installer before any network call, package or service operation.
func TestInstallDevSelection(t *testing.T) {
	raw, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	script, _, found := strings.Cut(string(raw), "# === МИНИМУМ вопросов")
	if !found {
		t.Fatal("preflight boundary")
	}
	script = strings.NewReplacer("/usr/local/", "./local/", "/var/lib/", "./var/", "/etc/", "./etc/", `if [[ $EUID -ne 0 ]]`, "if false").Replace(script)
	for _, tc := range []struct{ name, pre, args, want string }{
		{"default", "", "", "SELECTED main 1"},
		{"dev", "", "--dev v2.1.5-dev.3", "SELECTED v2.1.5-dev.3 1"},
		{"previous-dev", "", "--dev v2.1.4-dev.6", ""},
		{"previous-dev1", "", "--dev v2.1.5-dev.1", ""},
		{"previous-dev2", "", "--dev v2.1.5-dev.2", ""},
		{"restore", "touch archive", "--restore archive", "SELECTED main 0"},
		{"missing", "", "--dev", ""}, {"unknown", "", "--deev v2.1.5-dev.3", ""},
		{"stable-tag", "", "--dev v2.1.4", ""}, {"wrong-dev", "", "--dev v2.1.4-dev.1", ""},
		{"path", "", "--dev v2.1.5-dev.3/other", ""},
		{"extra", "touch archive", "--dev v2.1.5-dev.3 --restore archive", ""},
		{"mixed", "touch archive", "--restore archive --dev v2.1.5-dev.3", ""},
		{"existing", "mkdir -p var/xkit-panel", "--dev v2.1.5-dev.3", ""},
		{"agent", "mkdir -p local/bin;touch local/bin/xkit-agent", "--dev v2.1.5-dev.3", ""},
		{"link", "mkdir var;ln -s absent var/xkit-panel", "--dev v2.1.5-dev.3", ""},
		{"unit", "mkdir -p etc/systemd/system;touch etc/systemd/system/xkit-panel.service", "--dev v2.1.5-dev.3", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"-c", tc.pre + "\n" + script + `echo SELECTED "$BRANCH" "$F2B_FRESH"`, "installer"}, strings.Fields(tc.args)...)
			cmd := exec.Command("bash", args...)
			cmd.Dir = t.TempDir()
			cmd.Env = []string{"PATH=/usr/bin:/bin"}
			out, err := cmd.CombinedOutput()
			if (err == nil) != (tc.want != "") || tc.want != "" && !strings.Contains(string(out), tc.want) {
				t.Fatalf("want %q got %v %s", tc.want, err, out)
			}
		})
	}
}
