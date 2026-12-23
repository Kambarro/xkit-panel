package xrayupdate

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func fleetHarness(t *testing.T, version string) *harness {
	t.Helper()
	h := migrationHarness(t, version)
	h.opts.LockPath = ""
	h.opts.Fleet = true
	t.Setenv("XRAY_LIVE", filepath.Join(h.root, "live"))
	return h
}

func (h *harness) fleetRun(t *testing.T, version string) (string, string, int) {
	t.Helper()
	script, err := ScriptWithOptions(version, h.opts)
	if err != nil {
		t.Fatal(err)
	}
	var out, diag strings.Builder
	cmd := exec.Command("/bin/bash", "-c", script)
	cmd.Stdout, cmd.Stderr = &out, &diag
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		t.Fatal(err)
	}
	return out.String(), diag.String(), cmd.ProcessState.ExitCode()
}

func TestFleetCurrent(t *testing.T) {
	h := fleetHarness(t, migrationVersion)
	t.Setenv("XRAY_FAIL_DOWNLOAD", "1")
	out, diag, rc := h.fleetRun(t, "1.0.0")
	if rc != 0 || out != "current 1.0.0\n" || diag != "" {
		t.Fatalf("current: rc=%d %q %q", rc, out, diag)
	}
	h.assertOld(t)
	h.assertNoStop(t)
	if dirs, err := filepath.Glob(filepath.Join(filepath.Dir(h.bin), ".xkit-xray-update-*")); err != nil || len(dirs) != 0 {
		t.Fatal("current left a work directory", dirs, err)
	}
	if strings.Contains(string(contents(t, h.log)), "\ncurl ") || string(contents(t, os.Getenv("XRAY_LIVE"))) != "Xray 1.0.0\n" {
		t.Fatal("download or live process mismatch")
	}
}

func TestFleetInitialState(t *testing.T) {
	for _, fault := range []string{"inactive", "stale", "cycle0", "locked"} {
		t.Run(fault, func(t *testing.T) {
			h := fleetHarness(t, migrationVersion)
			t.Setenv("XRAY_LIVE_FAULT", fault)
			if fault == "inactive" {
				if err := os.WriteFile(h.state, []byte("inactive"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "locked" {
				f, err := os.Create(h.bin + ".update.lock")
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
				if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
					t.Fatal(err)
				}
			}
			out, diag, rc := h.fleetRun(t, "1.0.0")
			if rc == 0 || out != "" || strings.Contains(diag, "XKIT_FLEET_ROLLED_BACK") || (fault == "locked" && rc != 75) {
				t.Fatalf("preflight: rc=%d %q %q", rc, out, diag)
			}
			h.assertOld(t)
			h.assertNoStop(t)
			if strings.Contains(string(contents(t, h.log)), "\ncurl ") {
				t.Fatal("download before verified process")
			}
		})
	}
}

func TestFleetUpdated(t *testing.T) {
	h := fleetHarness(t, migrationVersion)
	out, diag, rc := h.fleetRun(t, migrationVersion)
	if rc != 0 || out != "updated "+migrationVersion+"\n" || diag != "" {
		t.Fatalf("update: rc=%d %q %q", rc, out, diag)
	}
	if string(contents(t, os.Getenv("XRAY_LIVE"))) != "Xray "+migrationVersion+"\n" || strings.Contains(string(contents(t, h.config)), "vnext") {
		t.Fatal("wrong live core or configuration")
	}
}

const rollbackMarker = "XKIT_FLEET_ROLLED_BACK\n"

func TestFleetDelayedExec(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		h := fleetHarness(t, migrationVersion)
		t.Setenv("XRAY_LIVE_FAULT", "exec-delay")
		if rollback {
			t.Setenv("XRAY_FAIL_NEWSTART", "1")
		}
		out, diag, rc := h.fleetRun(t, migrationVersion)
		if !rollback && (rc != 0 || out != "updated "+migrationVersion+"\n") {
			t.Errorf("delayed start: %d %q %q", rc, out, diag)
		}
		if rollback && (rc == 0 || rc == 73 || !strings.HasSuffix(diag, rollbackMarker)) {
			t.Errorf("delayed rollback: %d %q %q", rc, out, diag)
		}
	}
}

func TestFleetRollback(t *testing.T) {
	for _, fault := range []string{"wrong", "cycle1", "version", "start"} {
		t.Run(fault, func(t *testing.T) {
			h := fleetHarness(t, migrationVersion)
			t.Setenv("XRAY_LIVE_FAULT", fault)
			if fault == "start" {
				t.Setenv("XRAY_FAIL_NEWSTART", "1")
			}
			out, diag, rc := h.fleetRun(t, migrationVersion)
			if rc == 0 || rc == 73 || out != "" || !strings.HasSuffix(diag, "\n"+rollbackMarker) || strings.Count(diag, rollbackMarker) != 1 {
				t.Fatalf("rollback: rc=%d %q %q", rc, out, diag)
			}
			h.assertOld(t)
			if string(contents(t, os.Getenv("XRAY_LIVE"))) != "Xray 1.0.0\n" || string(contents(t, h.config)) != legacyConfig {
				t.Fatal("wrong live core or configuration after rollback")
			}
		})
	}
}

func TestFleetUnconfirmedRollback(t *testing.T) {
	for _, fault := range []string{"cycle1", "recovery", "same", "older"} {
		t.Run(fault, func(t *testing.T) {
			version := migrationVersion
			if fault == "older" {
				version = "26.11.9"
			}
			h := fleetHarness(t, version)
			switch fault {
			case "cycle1":
				t.Setenv("XRAY_LIVE_FAULT", fault)
			case "same":
				t.Setenv("XRAY_RACE", fault)
			default:
				t.Setenv("XRAY_RACE", "recovery")
			}
			if fault != "same" {
				t.Setenv("XRAY_FAIL_NEWSTART", "1")
			}
			out, diag, rc := h.fleetRun(t, version)
			if rc != 73 || out != "" || strings.Contains(diag, "XKIT_FLEET_ROLLED_BACK") || strings.Contains(diag, "state restored") {
				t.Fatalf("unconfirmed rollback: rc=%d %q %q", rc, out, diag)
			}
			h.assertOld(t)
			if (fault == "recovery" || fault == "older") && string(contents(t, h.config)) != "other" {
				t.Fatal("lost concurrent edit")
			}
		})
	}
}
func TestFleetConcurrentEditBeforeStop(t *testing.T) {
	h := fleetHarness(t, migrationVersion)
	t.Setenv("XRAY_LIVE_FAULT", "edit")
	out, diag, rc := h.fleetRun(t, migrationVersion)
	if rc != 1 || out != "" || !strings.Contains(diag, "config changed") || string(contents(t, h.config)) != "other" {
		t.Fatalf("concurrent edit: rc=%d %q %q", rc, out, diag)
	}
	h.assertNoStop(t)
	h.assertOld(t)
}
