package nodesapi

// helpers.go — чистые хелперы домена нод (этап 1.4, шаг 2.7): расчёт срока
// действия, SSH-скрипты TLS/UFW, разбор host:port (с учётом IPv6).

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// nodeExpiry — YYYY-MM-DD приоритетнее expiry_days; пусто+0 = бессрочно.
func NodeExpiry(date string, days int) (int64, error) {
	date = strings.TrimSpace(date)
	if date != "" {
		parsed, err := time.Parse("2006-01-02", date)
		if err != nil {
			return 0, fmt.Errorf("expiry_date: ожидается YYYY-MM-DD")
		}
		return parsed.Add(24*time.Hour - time.Second).Unix(), nil
	}
	if days > 0 {
		return time.Now().AddDate(0, 0, days).Unix(), nil
	}
	return 0, nil
}

func EnsureTLSCert(domain string, sshCmd func(string) (string, error)) error {
	if domain == "" || net.ParseIP(domain) != nil {
		return fmt.Errorf("TLS требует домен ноды, а не IP; настройте DNS A/AAAA")
	}
	out, err := sshCmd(TLSCertScript(domain))
	if err != nil || !strings.Contains(out, "TLS_CERT_OK") {
		return fmt.Errorf("сертификат для %s не выпущен; проверьте DNS A/AAAA, порт 80 и nginx: %s", domain, strings.TrimSpace(out))
	}
	return nil
}

func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// nodeTLSCertScript выпускает только отсутствующий сертификат выбранного домена.
func TLSCertScript(domain string) string {
	return fmt.Sprintf(`domain=%s
cert="/etc/letsencrypt/live/$domain/fullchain.pem"
key="/etc/letsencrypt/live/$domain/privkey.pem"
if [ -s "$cert" ] && [ -s "$key" ]; then
  echo TLS_CERT_OK
  exit 0
fi
if [ -e "$cert" ] || [ -L "$cert" ] || [ -e "$key" ] || [ -L "$key" ]; then
  echo 'TLS_CERT_ERROR: incomplete existing certificate; check the selected domain' >&2
  exit 1
fi
nginx_plugin() {
  plugins=$(certbot plugins --authenticators 2>/dev/null) || return 1
  printf '%%s\n' "$plugins" | grep -Eq '^[[:space:]]*\*[[:space:]]+nginx[[:space:]]*$'
}
if ! command -v certbot >/dev/null 2>&1 || ! nginx_plugin; then
  apt-get update -qq && apt-get install -y -qq --no-upgrade python3-certbot-nginx certbot || exit 1
  nginx_plugin || { echo 'TLS_CERT_ERROR: certbot nginx plugin unavailable' >&2; exit 1; }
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
echo TLS_CERT_OK`, ShellQuote(domain))
}

func FirewallScript(sshPort, tunnelPort int, tunnelProto string) string {
	return fmt.Sprintf(`command -v ufw >/dev/null || { apt-get install -y -qq ufw >/dev/null 2>&1; }
ufw default deny incoming >/dev/null 2>&1
ufw default allow outgoing >/dev/null 2>&1
ufw allow %d/tcp comment 'XKIT:node-ssh' >/dev/null 2>&1
ufw allow 80/tcp comment 'XKIT:node-http' >/dev/null 2>&1
ufw allow 443/tcp comment 'XKIT:node-https' >/dev/null 2>&1
ufw allow %d/%s comment 'XKIT:node-tunnel' >/dev/null 2>&1
ufw --force enable >/dev/null 2>&1
echo FW_OK`, sshPort, tunnelPort, tunnelProto)
}

// parseNodeHostSSHPort отделяет SSH-порт от адреса, не путая его с последним hextet IPv6.
func ParseHostSSHPort(raw string) (string, int, error) {
	raw = strings.TrimSpace(raw)
	host, portText := raw, ""
	if strings.HasPrefix(raw, "[") {
		end := strings.Index(raw, "]")
		if end < 0 {
			return "", 0, fmt.Errorf("некорректный IPv6-адрес")
		}
		host = raw[1:end]
		rest := raw[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", 0, fmt.Errorf("некорректный адрес ноды")
			}
			portText = rest[1:]
		}
	} else if strings.Count(raw, ":") == 1 {
		if i := strings.LastIndexByte(raw, ':'); i >= 0 {
			host, portText = raw[:i], raw[i+1:]
		}
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", 0, fmt.Errorf("host обязателен")
	}
	port := 22
	if portText != "" || strings.HasSuffix(raw, ":") {
		n, err := strconv.Atoi(portText)
		if err != nil || n < 1 || n > 65535 {
			return "", 0, fmt.Errorf("SSH-порт должен быть числом 1..65535")
		}
		port = n
	}
	return host, port, nil
}
