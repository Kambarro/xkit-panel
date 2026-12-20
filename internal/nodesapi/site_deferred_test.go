package nodesapi

import (
	"strings"
	"testing"
)

func TestDeferredSiteExplainsMain(t *testing.T) {
	n := camoTarget{host: "edge.example.org", port: 443, ssh: 22, transport: "xhttp-reality", config: `{}`}
	e := n.eligible()
	if e == nil || !strings.Contains(e.Error(), "MAIN 2.1.0") || !strings.Contains(e.Error(), "443") || SiteMigrationEnabled {
		t.Fatal(e)
	}
}
