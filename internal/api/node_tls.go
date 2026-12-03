package api

import (
	"fmt"
	"net"
	"strings"
)

func ensureNodeTLSCert(domain string, sshCmd func(string) (string, error)) error {
	if domain == "" || net.ParseIP(domain) != nil {
		return fmt.Errorf("TLS требует домен ноды, а не IP; настройте DNS A/AAAA")
	}
	out, err := sshCmd(nodeTLSCertScript(domain))
	if err != nil || !strings.Contains(out, "TLS_CERT_OK") {
		return fmt.Errorf("сертификат для %s не выпущен; проверьте DNS A/AAAA, порт 80 и nginx: %s", domain, strings.TrimSpace(out))
	}
	return nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// nodeTLSCertScript выпускает только отсутствующий сертификат выбранного домена.
func nodeTLSCertScript(domain string) string {
	return fmt.Sprintf(`domain=%s
cert="/etc/letsencrypt/live/$domain/fullchain.pem"
key="/etc/letsencrypt/live/$domain/privkey.pem"
if [ -s "$cert" ] && [ -s "$key" ]; then
  echo TLS_CERT_OK
  exit 0
fi
if ! command -v certbot >/dev/null 2>&1; then
  apt-get update -qq && apt-get install -y -qq certbot python3-certbot-nginx
fi
certbot certonly --nginx -d "$domain" --non-interactive --agree-tos --register-unsafely-without-email --quiet || {
  rc=$?
  echo "TLS_CERT_ERROR: certbot failed ($rc); check DNS A/AAAA, port 80 and nginx" >&2
  exit "$rc"
}
if [ ! -s "$cert" ] || [ ! -s "$key" ]; then
  echo "TLS_CERT_ERROR: certificate files missing after certbot" >&2
  exit 1
fi
echo TLS_CERT_OK`, shellQuote(domain))
}
