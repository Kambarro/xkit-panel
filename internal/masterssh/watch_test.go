package masterssh

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSSHWatchdog(t *testing.T) {
	for _, reason := range []string{"expiry", "boot", "wrong-id", "in-time"} {
		t.Run(reason, func(t *testing.T) {
			f := trial(t)
			id := f.begin(t)
			if reason == "expiry" || reason == "wrong-id" {
				f.nowAt = f.nowAt.Add(5 * time.Minute)
			}
			if reason == "boot" {
				f.boot = func() string { return "next" }
			}
			if reason == "wrong-id" {
				id = strings.Repeat("d", 24)
			}
			done, e := f.tick(id)
			if e != nil || done == (reason == "in-time") {
				t.Fatal(done, e)
			}
			if (f.firewall == "legacy") != (reason == "expiry" || reason == "boot") {
				t.Fatal(f.trace)
			}
		})
	}
}
func TestSSHGuardUnit(t *testing.T) {
	id := strings.Repeat("e", 24)
	unit := serviceBody(id)
	for _, token := range []string{"Type=exec", "Restart=on-failure", "WantedBy=multi-user.target", "/var/lib/xkit-ssh/xkit-panel ssh-watch " + id} {
		if !strings.Contains(unit, token) {
			t.Fatal(token)
		}
	}
	if serviceBody("x\nExecStart=foo") != "" {
		t.Fatal("unit injection")
	}
}
func TestSSHJournal(t *testing.T) {
	f := trial(t)
	id := f.begin(t)
	r, err := f.load()
	if err != nil || r.ID != id {
		t.Fatal(err)
	}
	if err = os.Chmod(filepath.Join(f.dir, "state.json"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = f.load(); err == nil {
		t.Fatal("public journal accepted")
	}
	if _, err = f.confirm(); err == nil {
		t.Fatal("proof for unsafe journal")
	}
}
func TestSSHGuardBackup(t *testing.T) {
	d := t.TempDir()
	// Host ACL IDs need not be mapped inside a user namespace. Use a stock
	// file for this fixture, without changing permissions outside t.TempDir.
	if err := syscall.Removexattr(d, "system.posix_acl_default"); err != nil && err != syscall.ENODATA && err != syscall.ENOTSUP {
		t.Fatal(err)
	}
	cfg := filepath.Join(d, "sshd_config")
	stage := cfg + ".xkit.ZZYYXX"
	if e := os.Mkdir(stage, 0700); e != nil {
		t.Fatal(e)
	}
	backup := stage + "/original"
	candidate := stage + "/candidate"
	for path, body := range map[string]string{cfg: "# original\n", backup: "# original\n", candidate: "Port 22123\nPort 22\n# original\n"} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f := trial(t)
	r := &record{Port: 22123}
	if e := f.keepConfig(cfg, backup, candidate, r); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(cfg, []byte("# changed\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := f.originalConfig(cfg, r); e == nil {
		t.Fatal("foreign change not protected")
	}
	if e := f.keepConfig(cfg, backup, candidate, r); e == nil {
		t.Fatal("stale backup accepted")
	}
}
