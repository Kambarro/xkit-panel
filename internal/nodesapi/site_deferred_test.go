package nodesapi

import (
	"strings"
	"testing"
)

func TestSiteRepairRequiresSeparateMigration(t *testing.T) {
	n := camoTarget{host: "edge.example.org", port: 443, ssh: 22, transport: "xhttp-reality", config: `{}`}
	e := n.eligible()
	if e == nil || !strings.Contains(e.Error(), "отдельно подключить сайт") || !strings.Contains(e.Error(), "443") {
		t.Fatal(e)
	}
}
