package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Invalid requests must never fall through to normal startup or open a database.
func TestInstallDevCLI(t *testing.T) {
	if os.Getenv("TEST_INSTALL_CLI") == "1" {
		if !runUpdateCLI(append([]string{"--finish-dev-install"}, strings.Fields(os.Getenv("TEST_INSTALL_ARGS"))...)) {
			os.Exit(42)
		}
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{"", "2.1.3", "2.1.3 2.1.4-dev.3", "2.1.3 2.1.4-dev.3 extra"} {
		cmd := exec.Command(exe, "-test.run=^TestInstallDevCLI$")
		cmd.Env = []string{"TEST_INSTALL_CLI=1", "TEST_INSTALL_ARGS=" + args}
		cmd.Dir = t.TempDir()
		out, e := cmd.CombinedOutput()
		if e == nil || cmd.ProcessState.ExitCode() != 1 || !strings.Contains(string(out), "XKIT update/recovery:") {
			t.Fatalf("invalid or unverified caller not rejected: %s %v", out, e)
		}
	}
}
