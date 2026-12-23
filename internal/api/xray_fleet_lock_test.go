package api

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

// Run the actual shell transaction after loss of the panel-side descriptor.
// A competing restore must still lose the lock before the first service probe.
func TestXrayFleetIndependentGuard(t *testing.T) {
	s, _ := fleetFixture(t)
	dir := t.TempDir()
	db := filepath.Join(dir, "panel.db")
	t.Setenv("XKIT_DB", db)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(dir, "systemd-run"), []byte(`#!/bin/bash
set -eu
while [[ "$1" != /bin/bash ]];do shift;done
# Use disposable paths for binary/config/lock; never execute the host service manager.
body=${3//\/usr\/local\/bin\/xray/$XKIT_DB.bin}
body=${body//\/usr\/local\/etc\/xray\/config.json/$XKIT_DB.cfg}
exec /bin/bash -c "$body"
`), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(`#!/bin/bash
touch "$XKIT_DB.entered"
for i in {1..500}; do [[ -f "$XKIT_DB.released" ]] && break; sleep .01; done
[[ -f "$XKIT_DB.released" ]] || exit 1
if flock -n "$XKIT_DB.restore.lock" true;then echo unsafe >"$XKIT_DB.probe";else echo protected >"$XKIT_DB.probe";fi
exit 1
`), 0700); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".bin", ".cfg"} {
		if err := os.WriteFile(db+suffix, []byte("#"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	old, hook := xrayUpdateRun, reconcileXrayHook
	defer func() { xrayUpdateRun, reconcileXrayHook = old, hook }()
	reconcileXrayHook = func() {}
	xrayUpdateRun = func(script string) (string, string, error) {
		cmd := exec.Command("/bin/bash", "-c", script)
		return "", "", cmd.Run()
	}
	release, err := panelupdate.AcquireFleetJob(db)
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan string, 1)
	go func() { stopped <- s.runFleetStep(fleetNode{}, "26.11.9") }()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(db + ".entered"); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	release() // the panel exits while the independent worker is still checking the service
	if err := os.WriteFile(db+".released", nil, 0600); err != nil {
		t.Error(err)
	}
	if state := <-stopped; state != "unconfirmed" {
		t.Fatal(state)
	}
	if result, err := os.ReadFile(db + ".probe"); err != nil || string(result) != "protected\n" {
		t.Fatalf("independent worker not protected: %q %v", result, err)
	}
	if unlock, err := panelUpdateAcquireLock(); err != nil {
		t.Fatal(err)
	} else {
		unlock()
	}
}
