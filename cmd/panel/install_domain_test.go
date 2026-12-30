package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Certbot names and the renewal CLI must agree before package installation.
func TestRenewalDomainPreflight(t *testing.T) {
	raw, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, part, ok := strings.Cut(string(raw), `DOMAIN="${XKIT_DOMAIN:-}"`)
	block, _, end := strings.Cut(part, "# === архитектура")
	if !ok || !end {
		t.Fatal("missing domain validation")
	}
	for _, tc := range []struct{ input, want string }{
		{"Example.ORG", "example.org"}, {"192.0.2.1", "192.0.2.1"}, {"panel.lab.example", "panel.lab.example"},
		{"lab..example", ""}, {"test.-name.example", ""}, {strings.Repeat("d", 64) + ".example", ""},
	} {
		cmd := exec.Command("bash", "-euc", `DOMAIN=$1`+block+`printf 'checked:%s' "$DOMAIN"`, "test", tc.input)
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if (err == nil) != (tc.want != "") || err == nil && !strings.HasSuffix(string(out), "checked:"+tc.want) {
			t.Errorf("input %q: expected %q, got %v %s", tc.input, tc.want, err, out)
		}
	}
}
