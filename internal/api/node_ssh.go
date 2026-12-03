package api

import (
	"fmt"
	"strconv"
	"strings"
)

func (s *Server) nodeSSHPort(host string) int {
	port := 22
	if s.store != nil {
		_ = s.store.DB().QueryRow(`SELECT ssh_port FROM nodes WHERE host=? ORDER BY updated_at DESC LIMIT 1`, host).Scan(&port)
	}
	if port < 1 || port > 65535 {
		return 22
	}
	return port
}

func nodeFirewallScript(sshPort, tunnelPort int, tunnelProto string) string {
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
func parseNodeHostSSHPort(raw string) (string, int, error) {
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
