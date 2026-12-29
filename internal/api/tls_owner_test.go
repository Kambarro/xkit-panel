package api

import (
	"os"
	"strings"
	"testing"
)

func TestMasterRenewalOwnership(t *testing.T) {
	fresh := renderTLSVhost(t, "")
	file := t.TempDir() + "/panel.conf"
	for _, tc := range []struct {
		name, content string
		allowed       bool
	}{
		{"default", fresh, true}, {"old", nginxLegacy(), true}, {"custom-camo", strings.ReplaceAll(fresh, "/var/www/camo;", "/var/www/camo-custom;"), true},
		{"tg", insertTGWebBlock(fresh, "test01"), true},
		{"custom", fresh + "# custom\n", false}, {"prior", nginxPreWebroot(nginxLegacy()), false},
		{"wrong-prefix", strings.ReplaceAll(fresh, nginxTestPrefix, "/0000000000000000"), false},
		{"self-signed", strings.ReplaceAll(fresh, "/etc/letsencrypt/live/"+nginxTestDomain, "/etc/xkit-panel/tls"), false},
		{"other-root", strings.ReplaceAll(fresh, "/var/www/xkit-acme", "/other"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(file, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			if ok := masterRenewalVhost(file, nginxTestPrefix, nginxTestDomain); ok != tc.allowed {
				t.Errorf("got %t", ok)
			}
		})
	}
	if err := os.WriteFile(file, []byte(fresh), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0666); err != nil {
		t.Fatal(err)
	}
	if masterRenewalVhost(file, nginxTestPrefix, nginxTestDomain) {
		t.Error("untrusted vhost")
	}
}
