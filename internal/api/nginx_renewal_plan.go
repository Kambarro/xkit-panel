package api

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
)

// Keep the installer’s canonical DNS and Certbot filename limits.
var renewalDNS = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

const renewalACME = `    # ACME challenge для renew (certbot --webroot): должен отдаваться до try_files
    location /.well-known/acme-challenge/ { root /var/www/xkit-acme; default_type text/plain; }
`

// renewalTemplate validates the whole installer vhost before planning any edits.
func renewalTemplate(conf, prefix, domain string) (string, error) {
	if len(conf) > 64<<10 || len(domain) > 246 || !renewalDNS.MatchString(domain) {
		return "", errUnknownNginx
	}
	cert := "/etc/letsencrypt/live/" + domain
	if !strings.Contains(conf, "    ssl_certificate "+cert+"/fullchain.pem;\n    ssl_certificate_key "+cert+"/privkey.pem;\n") {
		return "", errUnknownNginx
	}
	next, err := splitNginxAPI(conf, prefix, domain)
	if err != nil {
		return "", earlyRenewalError(conf, prefix, domain)
	}
	next = strings.Replace(next, "    listen 127.0.0.1:8081;\n", "    listen 127.0.0.1:8081 bind;\n", 1)
	if !strings.Contains(next, renewalACME) {
		// Only the HTTP try_files immediately precedes the dispatcher server.
		const endHTTP = "    location / { try_files $uri $uri/ /index.html; }\n}\n# plaintext fallback"
		if !strings.Contains(next, endHTTP) {
			return "", errUnknownNginx
		}
		next = strings.Replace(next, endHTTP, renewalACME+endHTTP, 1)
	}
	if len(next) > 64<<10 { // panelNginxFile must be able to read back the result.
		return "", errUnknownNginx
	}
	return next, nil
}

// Identify obsolete installer layouts only for diagnostics, never for rewriting.
func earlyRenewalError(conf, prefix, domain string) error {
	if !regexp.MustCompile(`^/[0-9a-f]{16}$`).MatchString(prefix) ||
		regexp.MustCompile(`\$(SECRET|DOMAIN|CERT_DIR|CAMO_DIR)`).MatchString(conf) {
		return errUnknownNginx
	}
	normalized := strings.NewReplacer(
		"server_name "+domain+";", "server_name $DOMAIN;",
		"/etc/letsencrypt/live/"+domain+"/", "$CERT_DIR/",
		"root /var/www/camo;", "root $CAMO_DIR;",
		prefix, "/$SECRET",
	).Replace(conf)
	switch fmt.Sprintf("%x", sha256.Sum256([]byte(normalized))) {
	case "fcfe1d7a609bd1875cbcc17e9a4fa60ea9229f287ba0d6f2a7fe2f376e95bf31": // fca88ad
		return fmt.Errorf("ранний шаблон sites-available вместо conf.d: %w", errUnknownNginx)
	case "3a103dea4a81b1d9353d0605074bf147a2cc9868d76f95fef84376ccf2022d9b": // 11bcddf
		return fmt.Errorf("в раннем шаблоне нет локального входа 8081: %w", errUnknownNginx)
	case "63a2f421d9f1d3fa0e307f25d12ea3f5664ce75c0aea94d2b29984d13436e9ba": // 02d9fe3
		return fmt.Errorf("в раннем шаблоне нет блока @updating для разделения ошибок API: %w", errUnknownNginx)
	}
	return errUnknownNginx
}
