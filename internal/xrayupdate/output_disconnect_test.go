package xrayupdate

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A detached launcher may lose its output consumers. Diagnostics must never
// interrupt rollback after the replacement has failed to start.
func TestClosedOutputDoesNotAbortRollback(t *testing.T) {
	for _, mode := range []string{"closed-both", "closed-stderr", "broken-pipe"} {
		t.Run(mode, func(t *testing.T) {
			h := newHarness(t)
			t.Setenv("XRAY_FAIL_NEWSTART", "1")
			script, err := ScriptWithOptions("2.0.0", h.opts)
			if err != nil {
				t.Fatal(err)
			}
			launcher := `exec 1>&- 2>&-; exec /bin/bash -c "$1"`
			if mode == "closed-stderr" {
				launcher = `exec 2>&-; exec /bin/bash -c "$1"`
			}
			if mode == "broken-pipe" {
				launcher = `exec /bin/bash -c "$1"`
			}
			cmd := exec.Command("/bin/bash", "-c", launcher, "disconnected-output", script)
			if mode == "broken-pipe" {
				r, w, err := os.Pipe()
				if err != nil {
					t.Fatal(err)
				}
				r.Close()
				defer w.Close()
				cmd.Stdout, cmd.Stderr = w, w
			}
			if err := cmd.Run(); err == nil {
				t.Fatal("replacement start failure reported success")
			}
			calls, err := os.ReadFile(h.log)
			if err != nil || !strings.Contains(string(calls), "'start'") {
				t.Fatalf("test never reached replacement start: calls=%q error=%v", calls, err)
			}
			h.assertOld(t)
			state, err := os.ReadFile(h.state)
			if err != nil || string(state) != "active" {
				t.Fatalf("previous service not recovered: state=%q error=%v", state, err)
			}
			config, err := os.ReadFile(h.config)
			if err != nil || string(config) != "{}\n" {
				t.Fatalf("configuration changed: %q error=%v", config, err)
			}
		})
	}
}
