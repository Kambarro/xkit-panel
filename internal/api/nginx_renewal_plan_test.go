package api

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func checkRenewalTarget(t *testing.T, conf, want string) {
	t.Helper()
	got, err := renewalTemplate(conf, nginxTestPrefix, nginxTestDomain)
	if err != nil || got != want {
		t.Fatalf("wrong target (ACME=%t, bind=%t, APIs=%d): %v", strings.Contains(got, nginxWebroot), strings.Contains(got, "8081 bind;"), strings.Count(got, "proxy_intercept_errors off;"), err)
	}
	if again, err := renewalTemplate(got, nginxTestPrefix, nginxTestDomain); err != nil || again != got {
		t.Fatalf("second plan changed target: %v", err)
	}
	path := t.TempDir() + "/xkit-panel.conf"
	if err := os.WriteFile(path, []byte(got), 0600); err != nil {
		t.Fatal(err)
	}
	if renewalVhostStamp(path, nginxTestPrefix, nginxTestDomain) == "" {
		t.Fatal("renewal refused the target")
	}
}

func TestRenewalTemplatePreWebrootAfterWebRepair(t *testing.T) {
	// The Doctor may have added bind and the split API before renewal.
	fresh := renderTLSVhost(t, "1")
	want := strings.ReplaceAll(fresh, "        client_max_body_size 129m;\n", "")
	checkRenewalTarget(t, nginxPreWebroot(fresh), want)
	public := strings.Replace(want, "    server_name ", "    listen 8443 ssl;\n    server_name ", 1)
	checkRenewalTarget(t, nginxPreWebroot(public), public)
	checkRenewalTarget(t, strings.Replace(nginxPreWebroot(public), "8081 bind;", "8081;", 1), public)
}

func TestRenewalTemplateInstallHistory(t *testing.T) {
	// One fixture per distinct install.sh heredoc, including both 8443 scopes.
	data, err := os.ReadFile("testdata/nginx-02d9fe3.conf")
	if err != nil {
		t.Fatal(err)
	}
	plain := string(data)
	two, _, _ := strings.Cut(plain, "# plaintext fallback")
	sites := strings.Replace(two, `    location ~ "^/s[0-9a-f]{12}/" { proxy_pass http://127.0.0.1:8080; proxy_set_header Host $host; }`+"\n", "", 1)
	for _, tc := range []struct{ rev, conf, reason string }{
		{"fca88ad", sites, "sites-available"},
		{"11bcddf", two, "8081"},
		{"02d9fe3", plain, "@updating"},
	} {
		t.Run(tc.rev, func(t *testing.T) {
			got, err := renewalTemplate(tc.conf, nginxTestPrefix, nginxTestDomain)
			if got != "" || !errors.Is(err, errUnknownNginx) || !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("want refusal with %s: %v", tc.reason, err)
			}
			if _, err := renewalTemplate(tc.conf+"# custom\n", nginxTestPrefix, nginxTestDomain); err != errUnknownNginx {
				t.Fatalf("custom mistaken for installer: %v", err)
			}
		})
	}
	local := renderTLSVhost(t, "")
	public := strings.Replace(local, "    server_name ", "    listen 8443 ssl;\n    server_name ", 1)
	noLimit := func(s string) string { return strings.ReplaceAll(s, "        client_max_body_size 129m;\n", "") }
	oldPublic := noLimit(nginxLegacy())
	oldLocal := strings.Replace(oldPublic, "    listen 8443 ssl;\n", "", 1)
	for _, tc := range []struct{ rev, conf, want string }{
		{"864c4c6", nginxPreWebroot(oldLocal), noLimit(local)},
		{"baf0b34", oldLocal, noLimit(local)},
		{"c2e296b", oldPublic, noLimit(public)},
		{"1a3f92f", nginxLegacy(), public},
		{"fc69b4b", nginxInstall(t), public},
		{"91de555", public, public},
		{"0afa6ae", local, local},
	} {
		t.Run(tc.rev, func(t *testing.T) {
			checkRenewalTarget(t, tc.conf, tc.want)
			withOverrides := func(s string) string {
				s = strings.ReplaceAll(s, "/var/www/camo;", "/var/www/camo-custom;")
				s = strings.Replace(s, "    listen 80;\n", "    listen 80;\n    listen [::]:80;\n", 1)
				return insertTGWebBlock(s, "Test_web-1")
			}
			checkRenewalTarget(t, withOverrides(tc.conf), withOverrides(tc.want))
		})
	}
}

func TestRenewalTemplateRefusesForeign(t *testing.T) {
	fresh := renderTLSVhost(t, "1")
	prior := nginxPreWebroot(nginxLegacy())
	const cert = "/etc/letsencrypt/live/" + nginxTestDomain
	for name, conf := range map[string]string{
		"self-signed":       strings.ReplaceAll(fresh, cert, "/etc/xkit-panel/tls"),
		"prior self-signed": strings.ReplaceAll(prior, cert, "/etc/xkit-panel/tls"),
		"key":               strings.Replace(fresh, cert+"/privkey.pem", cert+"-0001/privkey.pem", 1),
		"mixed domain":      strings.Replace(prior, "server_name "+nginxTestDomain, "server_name example.net", 1),
		"foreign domain":    strings.ReplaceAll(fresh, nginxTestDomain, "example.net"),
		"secret":            strings.ReplaceAll(fresh, nginxTestPrefix, "/0000000000000000"),
		"partial API":       strings.Replace(prior, nginxUpdating, nginxUpdating+strings.ReplaceAll(nginxAPI, "/$SECRET", nginxTestPrefix), 1),
		"mixed secret":      strings.Replace(fresh, nginxTestPrefix, "/0000000000000000", 1),
		"foreign TG":        strings.Replace(insertTGWebBlock(prior, "test01"), "65s;", "66s;", 1),
		"foreign root":      strings.Replace(fresh, "/var/www/xkit-acme", "/other", 1),
		"foreign listener":  strings.Replace(prior, "127.0.0.1:8081;", "8081;", 1),
		"no HTTP":           strings.Replace(prior, "    listen 80;\n", "", 1),
		"limit":             strings.ReplaceAll(fresh, "129m;", "130m;"),
		"extra vhost":       prior + fresh,
		"custom":            prior + "# note\n",
		"incomplete":        strings.Replace(fresh, nginxWebroot, "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := renewalTemplate(conf, nginxTestPrefix, nginxTestDomain); got != "" || err != errUnknownNginx {
				t.Fatalf("unsafe plan: %v", err)
			}
		})
	}
	for _, prefix := range []string{"", "/", "/short", "/0123456789ABCDEF", "/$SECRET"} {
		if got, err := renewalTemplate(strings.ReplaceAll(fresh, nginxTestPrefix, prefix), prefix, nginxTestDomain); got != "" || err != errUnknownNginx {
			t.Error("accepted malformed prefix")
		}
	}
	for _, domain := range []string{"", "localhost", "127.0.0.1", "proxy..example.com", "Proxy.example.com", "-x.example.com", "x-.example.com", strings.Repeat("a", 64) + ".example.com"} {
		if got, err := renewalTemplate(strings.ReplaceAll(fresh, nginxTestDomain, domain), nginxTestPrefix, domain); got != "" || err != errUnknownNginx {
			t.Errorf("accepted noncanonical domain %q", domain)
		}
	}
}
func TestRenewalTemplateFileLimit(t *testing.T) {
	// The input fits panelNginxFile but the split API would exceed its limit.
	old := nginxPreWebroot(nginxLegacy())
	n := (64<<10 - len(insertTGWebBlock(old, "a"))) / 4
	conf := insertTGWebBlock(old, strings.Repeat("a", n))
	if len(conf) > 64<<10 || len(conf) < 63<<10 {
		t.Fatal("bad boundary fixture")
	}
	if got, err := renewalTemplate(conf, nginxTestPrefix, nginxTestDomain); got != "" || err != errUnknownNginx {
		t.Fatalf("unreadable target: %v", err)
	}
}

func TestRenewalTemplateLegacyTGWeb(t *testing.T) {
	// Before 265a555 syncTGWebNginx inserted one location into TLS and
	// its shell heredoc added a second newline at EOF.
	const block = `# XKIT-TGWEB
location /test12345g/ {
    proxy_pass http://127.0.0.1:18080;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_buffering off;
}
# /XKIT-TGWEB
`
	add := func(s string) string { return strings.Replace(s, "\n}\nserver {", "\n"+block+"}\nserver {", 1) + "\n" }
	old := add(nginxPreWebroot(nginxLegacy()))
	want := add(strings.ReplaceAll(nginxInstall(t), "        client_max_body_size 129m;\n", ""))
	want = strings.Replace(want, "8081;", "8081 bind;", 1)
	checkRenewalTarget(t, old, want)
	for _, bad := range []string{
		strings.Replace(old, "18080;", "18081;", 1),
		strings.Replace(old, "test12345g", "$TGWEB", 1),
		strings.Replace(old, "test12345g", "test12345x", 1),
		insertTGWebBlock(old, "test01"),
		strings.Replace(old, "test12345g", nginxTestPrefix[1:], 1),
		strings.Replace(old, block, block+block, 1),
		strings.Replace(old, block, "", 1) + block,
		strings.Replace(old, "3600s;", "60s;", 1),
		old + "# custom\n",
	} {
		if got, err := renewalTemplate(bad, nginxTestPrefix, nginxTestDomain); got != "" || err != errUnknownNginx {
			t.Fatalf("unsafe legacy Telegram plan: %v", err)
		}
	}
}
