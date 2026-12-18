package nodesapi

import (
	"os"
	"strings"
	"testing"
)

func TestNoBroadWorkingPortAccess(t *testing.T) {
	for _, path := range []string{"transport.go", "tunnel.go", "../api/awg_cascade.go"} {
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		text := string(b)
		if path == "transport.go" || path == "tunnel.go" {
			apply := "if err := a.DeliverNodeConfig("
			if path == "tunnel.go" {
				apply = "if err := a.applyBothEnds("
			}
			before, _, ok := strings.Cut(text, apply)
			if !ok || !strings.Contains(before, "if err := a.EnsureTunnelAccess(") {
				t.Errorf("%s: must check UFW before apply", path)
			}
		}
		if strings.Contains(text, "ufw allow %d/") || strings.Contains(text, "ufw delete allow") || !strings.Contains(text, "EnsureTunnelAccess(") {
			t.Errorf("%s: working port access is not scoped to the master", path)
		}
	}
}
