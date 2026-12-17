package main

import (
	"os/exec"
	"strings"
	"testing"
)

func TestBridgeRejectsUnsignedBuild(t *testing.T) {
	// The test executable must never be treated as a release.
	cmd := exec.Command("go", "run", ".", "--bridge-dev")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "clean dev release required") {
		t.Fatalf("unexpected result %v: %s", err, out)
	}
}
