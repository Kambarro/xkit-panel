package main

import (
	"os"
	"os/exec"
	"testing"
)

// Invalid administrative commands must not reach store/open or server startup.
func TestMasterSSHCLI(t *testing.T) {
	if os.Getenv("TEST_SSH_DEV6_CLI") == "1" {
		os.Args = []string{"xkit-panel", "ssh-policy-version"}
		main()
		return
	}
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	c := exec.Command(exe, "-test.run=^TestMasterSSHCLI$")
	c.Dir = t.TempDir()
	c.Env = []string{"TEST_SSH_DEV6_CLI=1", "XKIT_DB=/dev/null/never.db"}
	b, e := c.Output()
	if e != nil || string(b) != "1\nPASS\n" {
		t.Fatalf("version did not exit safely: %v %q", e, b)
	}
}
