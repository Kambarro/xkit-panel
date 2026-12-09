package nodesapi

// ssh_harden.go — SSH-hardening ноды: генерация случайного SSH-порта, restrict
// мастера в authorized_keys, скрипты смены порта/MPTCP/DSA. Контракт общий с
// install.sh (диапазон + список исключений совпадают).
//
// Чистые функции (GenSSHPort/RestrictedKeyLine/EnsureRestrictedKey) тестируются
// напрямую; SSH-скрипты — через bash -n.

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"strings"
)

// ReservedSSHPorts — порты, которые НЕ выдаём генератору: системные (22, 80,
// 443), известные панели (8443/8444/62789) и популярные SSH-дефолты/каскады.
// Должно совпадать со списком в install.sh genSSHPort.
var ReservedSSHPorts = map[int]bool{
	22: true, 80: true, 443: true, 2222: true, 2200: true, 8022: true,
	8443: true, 8444: true, 10250: true, 62789: true,
}

// IsReservedSSHPort — true для запрещённых/системных портов.
func IsReservedSSHPort(port int) bool {
	if port < 1 || port > 65535 {
		return true
	}
	return ReservedSSHPorts[port]
}

// GenSSHPort — случайный порт 10000–65535, не из ReservedSSHPorts и не занятый
// (isBusy вызывается вызывающим: для ноды — проверка ss -tln на ноде по SSH).
// maxAttempts ограничивает поиск; если все заняты — 0 (вызывающий оставляет 22).
func GenSSHPort(isBusy func(int) bool) int {
	const lo, hi = 10000, 65535
	span := big.NewInt(int64(hi - lo + 1))
	for attempt := 0; attempt < 100; attempt++ {
		n, err := rand.Int(rand.Reader, span)
		if err != nil {
			return 0
		}
		port := lo + int(n.Int64())
		if IsReservedSSHPort(port) {
			continue
		}
		if isBusy != nil && isBusy(port) {
			continue
		}
		return port
	}
	return 0
}

// RestrictedKeyLine — строка authorized_keys с ограничением мастера:
// `from="<ip>",restrict <pubkey>`. restrict без command= оставляет shell для
// диагностики агентом (ТЗ). ip валидируется как IP/домен-суффикс вызывающим.
func RestrictedKeyLine(masterIP, pubkey string) string {
	pubkey = strings.TrimSpace(pubkey)
	if masterIP == "" || pubkey == "" {
		return pubkey
	}
	return fmt.Sprintf("from=%q,restrict %s", masterIP, pubkey)
}

// EnsureRestrictedKey — идемпотентная замена голого pubkey на restrict-строку в
// списке строк authorized_keys. Возвращает новый список:
//   - строка с этим pubkey уже с restrict → без изменений (идемпотентность);
//   - голый pubkey (без from=) → заменяется на restrict-строку;
//   - отсутствует → добавляется restrict-строка.
//
// Чистая функция — тестируется на слайсах.
func EnsureRestrictedKey(masterIP string, lines []string, pubkey string) []string {
	pubkey = strings.TrimSpace(pubkey)
	restrict := RestrictedKeyLine(masterIP, pubkey)
	out := make([]string, 0, len(lines)+1)
	seen := false
	for _, ln := range lines {
		l := strings.TrimSpace(ln)
		if l == "" {
			continue
		}
		if strings.HasSuffix(l, pubkey) {
			// уже restrict-строка для этого ключа — оставляем как есть
			if strings.HasPrefix(l, "from=") {
				out = append(out, l)
				seen = true
				continue
			}
			// голый pubkey — заменяем на restrict (не дублируем)
			if !seen {
				out = append(out, restrict)
				seen = true
			}
			continue
		}
		out = append(out, l)
	}
	if !seen {
		out = append(out, restrict)
	}
	return out
}

// InstallRestrictedKeyScript — shell: идемпотентно ставит restrict-строку для
// pubkey мастера в authorized_keys ноды. Если restrict-строка уже есть — exit 0;
// иначе убирает голый pubkey (если был) и добавляет restrict-строку.
// pubkey/restrict-line вставлены через single-quote (base64/IP безопасны внутри
// '…'; двойные кавычки в from=… интерпретируются литерально внутри '…').
func InstallRestrictedKeyScript(masterIP, pubkey string) string {
	pubkey = strings.TrimSpace(pubkey)
	line := RestrictedKeyLine(masterIP, pubkey)
	return fmt.Sprintf(`mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys
grep -qF '%s' ~/.ssh/authorized_keys && { chmod 600 ~/.ssh/authorized_keys; echo KEY_OK; exit 0; }
grep -vF '%s' ~/.ssh/authorized_keys > ~/.ssh/authorized_keys.xkit || true
echo '%s' >> ~/.ssh/authorized_keys.xkit
mv ~/.ssh/authorized_keys.xkit ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
echo KEY_OK`, line, pubkey, line)
}

// HardenNodeScript — MPTCP disable + удаление DSA hostkey ноды (идемпотентно).
// MPTCP: sysctl runtime + /etc/sysctl.d/99-xkit-mptcp.conf (переживает рестарт).
// DSA: удаляет /etc/ssh/ssh_host_dsa_key{,.pub}, вырезает HostKey dsa из конфига.
func HardenNodeScript() string {
	return `# MPTCP disable
sysctl -w net.mptcp.enabled=0 >/dev/null 2>&1 || true
cat > /etc/sysctl.d/99-xkit-mptcp.conf << 'MPTCPEOF'
net.mptcp.enabled=0
MPTCPEOF
# DSA hostkey removal
rm -f /etc/ssh/ssh_host_dsa_key /etc/ssh/ssh_host_dsa_key.pub
if [ -f /etc/ssh/sshd_config ]; then
  sed -i '/^HostKey .*ssh_host_dsa_key/d' /etc/ssh/sshd_config
fi
for d in /etc/ssh/sshd_config.d/*.conf; do
  [ -f "$d" ] || continue
  sed -i '/^HostKey .*ssh_host_dsa_key/d' "$d"
done
echo HARDEN_OK`
}

// ChangeSSHPortScript — добавляет Port <newPort> в sshd_config ноды (убирая
// прежние явные Port-директивы) и перезапускает sshd. Порт 22 в ufw НЕ трогается
// здесь — вызывающий открывает новый и (после проверки) удаляет 22 отдельно.
func ChangeSSHPortScript(newPort int) string {
	return fmt.Sprintf(`if grep -qE '^Port ' /etc/ssh/sshd_config; then
  sed -i 's/^Port .*/Port %d/' /etc/ssh/sshd_config
else
  sed -i '1i Port %d' /etc/ssh/sshd_config
fi
if sshd -t 2>/dev/null; then
  systemctl daemon-reload 2>/dev/null || true
  if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    systemctl restart ssh.socket 2>/dev/null || true
  else
    systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || true
  fi
  if ss -tln 2>/dev/null | grep -q ":%d "; then
    echo PORT_CHANGED
  else
    echo PORT_NOT_LISTENING
  fi
else
  sed -i 's/^Port .*/Port 22/' /etc/ssh/sshd_config 2>/dev/null || true
  systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || true
  echo PORT_INVALID
fi`, newPort, newPort, newPort)
}

// RestoreSSHPortScript — откат смены порта: вернуть Port 22 и перезапустить sshd.
// Применяется, если мастер не смог подключиться по новому порту.
func RestoreSSHPortScript() string {
	return `if grep -qE '^Port ' /etc/ssh/sshd_config; then
  sed -i 's/^Port .*/Port 22/' /etc/ssh/sshd_config
else
  sed -i '1i Port 22' /etc/ssh/sshd_config
fi
if sshd -t 2>/dev/null; then
  systemctl daemon-reload 2>/dev/null || true
  if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    systemctl restart ssh.socket 2>/dev/null || true
  else
    systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || true
  fi
fi
echo PORT_RESTORED`
}

// UFWAllowPortScript — открыть SSH-порт в ufw (идемпотентно: дубли правила
// безвредны). Применяется ДО смены порта, чтобы подключение по новому порту
// прошло, если ufw уже active (переустановка ноды).
func UFWAllowPortScript(port int) string {
	return fmt.Sprintf(`command -v ufw >/dev/null 2>&1 || exit 0
ufw allow %d/tcp comment 'XKIT:node-ssh' >/dev/null 2>&1
echo UFW_ALLOW_OK`, port)
}

// UFWDelete22Script — удалить правила ufw для 22/tcp (по номерам из ufw status
// numbered, с конца — индексы не плывут). Применяется ТОЛЬКО после успешной
// проверки подключения мастера по новому порту.
func UFWDelete22Script() string {
	return `command -v ufw >/dev/null 2>&1 || exit 0
ufw status numbered 2>/dev/null | grep -E '22/tcp' | grep -oE '\[[ ]*[0-9]+\]' | sed 's/\[//;s/\]//;s/ //g' | sort -rn | while read n; do
  ufw --force delete "$n" >/dev/null 2>&1
done
echo UFW_DEL22_OK`
}
