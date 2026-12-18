package firewall

import (
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
)

// Менеджер UFW для панели. ПРИНЦИП (требование владельца, «домохозяйка»):
// firewall — автоматика панели, не ручная работа. Default deny incoming.
// Включили протокол → открыли его порт. Выключили/удалили → закрыли.
// Лишние порты закрыты. SSH-порт НЕ трогаем никогда (иначе потеряем доступ):
// читаем из /var/lib/xkit-panel/ssh_port (случайный высокий порт от install.sh).
//
// Все правила панели помечены комментарием "XKIT:auto" чтобы отличать от ручных
// и безопасно чистить. Базовые TCP (22/80/443) не удаляются.

const tag = "XKIT:auto"
const Both = "tcp,udp"

var errUFWNotInstalled = errors.New("ufw не установлен (image без пакета)")

// Бинарь ставит install.sh; панель только сообщает об отсутствии ufw.
func requireUFW() error {
	if _, err := exec.LookPath("ufw"); err != nil {
		return errUFWNotInstalled
	}
	return nil
}

// UFWActive — активен ли ufw (единая точка проверки).
func UFWActive() bool {
	out, err := exec.Command("ufw", "status").Output()
	return err == nil && activeStatus(string(out))
}

func activeStatus(status string) bool {
	first, _, _ := strings.Cut(status, "\n")
	return strings.TrimSpace(first) == "Status: active"
}

// Installation owns SSH access and enablement. Runtime reconciliation must
// never widen a source-limited SSH rule or activate an unknown saved policy.
func EnsureBase(sshPort int) error {
	if err := requireUFW(); err != nil {
		return err
	}
	if sshPort < 1 || sshPort > 65535 {
		return errors.New("не определён SSH-порт")
	}
	if !UFWActive() {
		return errors.New("UFW выключен или недоступен: правила не изменены")
	}
	return nil
}

// OpenPort — открыть порт протокола (tcp/udp) с меткой XKIT:auto. Идемпотентно.
func OpenPort(port int, proto string) error {
	rulesMu.Lock()
	defer rulesMu.Unlock()
	if port <= 0 || port > 65535 {
		return fmt.Errorf("неверный порт %d", port)
	}
	if proto != "tcp" && proto != "udp" {
		proto = "tcp"
	}
	if !UFWActive() {
		return errors.New("UFW не активен")
	}
	rule := fmt.Sprintf("%d/%s", port, proto)
	out, err := exec.Command("ufw", "allow", rule, "comment", tag).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ufw allow %s: %w: %s", rule, err, out)
	}
	return nil
}

// ClosePort удаляет только правила панели для указанной пары порт/протокол.
func ClosePort(port int, proto string) error {
	if proto != "tcp" && proto != "udp" || !UFWActive() {
		return nil
	}
	return closeAuto(func(p int, transport string) bool { return p == port && transport == proto })
}

// Добавление IPv4 или удаление правила сдвигает номера в снимке UFW.
var rulesMu sync.Mutex

// Удаление по номеру не задевает ручное правило той же пары в другом
// семействе адресов. Идём с конца, чтобы номера оставались действительными.
func closeAuto(remove func(int, string) bool) error {
	rulesMu.Lock()
	defer rulesMu.Unlock()
	var errs []error
	out, err := exec.Command("ufw", "status", "numbered").Output()
	if err != nil {
		return fmt.Errorf("ufw status numbered: %w", err)
	}
	if !activeStatus(string(out)) {
		return errors.New("UFW не активен")
	}
	lines := strings.Split(string(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		body, comment, _ := strings.Cut(strings.TrimSpace(lines[i]), "#")
		if strings.TrimSpace(comment) != tag || !strings.HasPrefix(body, "[") {
			continue
		}
		index, rest, _ := strings.Cut(body[1:], "]")
		n, err := strconv.Atoi(strings.TrimSpace(index))
		fields := strings.Fields(rest)
		if err != nil || n <= 0 || len(fields) < 3 {
			continue
		}
		action := fields[1:]
		if action[0] == "(v6)" {
			action = action[1:]
		}
		if len(action) < 2 || action[0] != "ALLOW" || action[1] != "IN" {
			continue
		}
		port, proto, _ := strings.Cut(fields[0], "/")
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 || (proto != "tcp" && proto != "udp") {
			continue
		}
		if proto == "tcp" && (p == 22 || p == 80 || p == 443) {
			continue
		}
		if !remove(p, proto) {
			continue
		}
		if out, err := exec.Command("ufw", "--force", "delete", strconv.Itoa(n)).CombinedOutput(); err != nil {
			errs = append(errs, fmt.Errorf("ufw delete %s (#%d): %w: %s", fields[0], n, err, out))
		}
	}
	return errors.Join(errs...)
}

// AutoPorts — список портовcurrently открытых панелью (XKIT:auto), для сверки.
func AutoPorts() []string {
	out, err := exec.Command("bash", "-c", "ufw status | grep '"+tag+"' | awk '{print $1}'").Output()
	if err != nil {
		return nil
	}
	var ports []string
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimSpace(l)
		if l != "" {
			ports = append(ports, l)
		}
	}
	return ports
}

// Only explicit legacy XKIT protocol tags qualify. Never delete SSH fallback
// or administrator rules just because their port is not a panel inbound.
func CleanupLegacy(needed map[int]string, sshPort int) {
	rulesMu.Lock()
	defer rulesMu.Unlock()
	if !UFWActive() {
		return
	}
	// базовые порты которые всегда открыты (включая кастомный SSH)
	if sshPort < 1 || sshPort > 65535 {
		sshPort = 22
	}
	base := map[int]bool{22: true, 80: true, 443: true, 8443: true, sshPort: true}
	out, _ := exec.Command("bash", "-c", "ufw status numbered").Output()
	// собираем номера правил ALLOW на лишние порты (удаляем с конца чтобы номера не съезжали)
	type rule struct {
		num  int
		rule string
	}
	var toDelete []rule
	for _, line := range strings.Split(string(out), "\n") {
		// формат: "[ 3] 43419/tcp ALLOW IN Anywhere # XKIT:xhttp"
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "[") || !strings.Contains(line, "ALLOW IN") || !strings.HasSuffix(line, "# XKIT:xhttp") {
			continue
		}

		// извлечём номер и порт
		closeBracket := strings.Index(line, "]")
		if closeBracket < 0 {
			continue
		}
		numStr := strings.TrimSpace(line[1:closeBracket])
		n, err := strconv.Atoi(numStr)
		if err != nil {
			continue
		}
		rest := strings.TrimSpace(line[closeBracket+1:])
		portField := strings.Fields(rest)[0] // "43419/tcp"
		pp := strings.SplitN(portField, "/", 2)
		port, _ := strconv.Atoi(pp[0])
		if port < 1 || port > 65535 || base[port] {
			continue
		}
		if _, ok := needed[port]; ok {
			continue
		}
		toDelete = append(toDelete, rule{n, portField})
	}
	// удаляем с конца (номера не съезжают)
	for i := len(toDelete) - 1; i >= 0; i-- {
		exec.Command("bash", "-c", fmt.Sprintf("echo y | ufw delete %d", toDelete[i].num)).Run()
	}

}

// Sync — привести firewall к актуальному набору портов: открыть нужные, закрыть лишние XKIT:auto.
// needed = map[port]proto для всех активных протоколов/сервисов панели.
// Защита базовых портов и SSH относится только к TCP.
func Sync(needed map[int]string, sshPort int) error {
	if err := EnsureBase(sshPort); err != nil {
		return err
	}
	var errs []error
	for port, protocols := range needed {
		for _, proto := range strings.Split(protocols, ",") {
			if proto != "udp" && (port == 22 || port == sshPort) {
				continue
			}
			if err := OpenPort(port, proto); err != nil {
				errs = append(errs, err)
			}
		}
	}
	closeErr := closeAuto(func(p int, proto string) bool {
		if proto == "tcp" && p == sshPort {
			return false
		}
		want, ok := needed[p]
		if !ok {
			return true
		}
		if want == Both {
			return false
		}
		if want != "udp" {
			want = "tcp"
		} // как в OpenPort
		return want != proto
	})
	return errors.Join(append(errs, closeErr)...)
}

// Status — текстовый статус ufw для UI.
func Status() string {
	if err := requireUFW(); err != nil {
		return "ufw не установлен"
	}
	out, _ := exec.Command("ufw", "status", "verbose").CombinedOutput()
	return string(out)
}
