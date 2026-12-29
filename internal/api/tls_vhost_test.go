package api

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Render only the installer template, never publish or reload nginx here.
func renderTLSVhost(t *testing.T, ipv6 string) string {
	t.Helper()
	b, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	_, s, ok := strings.Cut(string(b), "# === nginx маскировка ===\n")
	if !ok {
		t.Fatal("nginx template")
	}
	s, _, ok = strings.Cut(s, "# === SSH HARDENING")
	if !ok {
		t.Fatal("nginx boundary")
	}
	cmd := exec.Command("bash", "-euc", s+`renderPanelVhost "$1"`, "test", ipv6)
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"PATH=/usr/bin:/bin", "DOMAIN=" + nginxTestDomain, "SECRET=" + nginxTestPrefix[1:], "CERT_DIR=/etc/letsencrypt/live/" + nginxTestDomain, "CAMO_DIR=/var/www/camo"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestMasterTLSListeners(t *testing.T) {
	old := nginxLegacy()
	fresh := renderTLSVhost(t, "")
	if strings.Count(fresh, "listen 127.0.0.1:8081 bind;") != 1 {
		t.Fatal("plaintext fallback must use an explicit local socket")
	}
	if _, err := splitNginxAPI(strings.Replace(fresh, "127.0.0.1:8081 bind;", "8081 bind;", 1), nginxTestPrefix, nginxTestDomain); err == nil {
		t.Fatal("accepted public plaintext fallback")
	}
	if strings.Count(fresh, "listen 8443 ssl;") != 1 || strings.Count(fresh, "listen 127.0.0.1:8443 ssl;") != 1 {
		t.Error("missing public HTTPS for Hysteria2 or local REALITY target")
	}
	dual := renderTLSVhost(t, "1")
	if dual == fresh || dual != strings.Replace(fresh, "    listen 80;\n", "    listen 80;\n    listen [::]:80;\n", 1) {
		t.Fatal("unexpected IPv6 template difference")
	}
	for _, conf := range []string{fresh, dual} {
		got, err := splitNginxAPI(conf, nginxTestPrefix, nginxTestDomain)
		if err != nil || got != conf {
			t.Errorf("stock vhost rejected: %v", err)
		}
		path := t.TempDir() + "/xkit-panel.conf"
		if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
			t.Fatal(err)
		}
		if !masterRenewalVhost(path, nginxTestPrefix, nginxTestDomain) {
			t.Error("new vhost not recognized for renewal")
		}
	}
	for _, changed := range []string{"listen [::]:8080;", "listen [::]:80 default_server;", "listen [::]:80;\n    listen [::]:80;"} {
		if _, err := splitNginxAPI(strings.Replace(dual, "listen [::]:80;", changed, 1), nginxTestPrefix, nginxTestDomain); err == nil {
			t.Errorf("accepted %q", changed)
		}
	}
	if got, err := splitNginxAPI(old, nginxTestPrefix, nginxTestDomain); err != nil || !strings.Contains(got, "listen 8443 ssl;") {
		t.Error("legacy direct access silently revoked")
	}
}

func TestMasterVhostPreflight(t *testing.T) {
	b, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	before, _, ok := strings.Cut(string(b), "# Fail2ban: preflight")
	_, guard, found := strings.Cut(before, "# До любых изменений, включая установку пакетов и смену реквизитов.\n")
	if !ok || !found {
		t.Fatal("preflight boundary")
	}
	for _, original := range []string{nginxLegacy(), "custom", "dangling", "directory", "empty"} {
		d := t.TempDir()
		path := d + "/xkit-panel.conf"
		switch original {
		case "dangling":
			err = os.Symlink("missing", path)
		case "directory":
			err = os.Mkdir(path, 0700)
		case "empty":
			err = os.WriteFile(path, nil, 0600)
		default:
			err = os.WriteFile(path, []byte(original), 0600)
		}
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "-euc", strings.ReplaceAll(guard, "/etc/nginx/conf.d", d))
		cmd.Dir = d
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "обновлен") {
			t.Error("existing vhost did not redirect to panel update")
		}
		if original == nginxLegacy() || original == "custom" {
			if data, err := os.ReadFile(path); err != nil || string(data) != original {
				t.Error("existing vhost changed")
			}
		}
	}
}
