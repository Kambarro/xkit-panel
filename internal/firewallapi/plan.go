package firewallapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/firewall"
)

type purpose string

const (
	clientPort  purpose = "Xray"
	hy2Port     purpose = "Hysteria2"
	awgPort     purpose = "AmneziaWG"
	localPort   purpose = "локальный вход"
	sitePort    purpose = "сайт"
	servicePort purpose = "служебный порт"
	sshPort     purpose = "SSH"
)

type consumer struct {
	port       int
	proto, tag string
	use        purpose
}

type portPlan []consumer

// Храним всех потребителей до проекции в формат UFW: локальный TCP
// не требует ALLOW, но мешает занять тот же порт на всех адресах.
func (ports portPlan) needed(withSite bool) map[int]string {
	needed := map[int]string{}
	for _, c := range ports {
		switch c.use {
		case localPort, servicePort, sshPort:
			continue
		case sitePort:
			if !withSite {
				continue
			}
		}
		if prior := needed[c.port]; prior != "" && prior != c.proto {
			needed[c.port] = firewall.Both
		} else {
			needed[c.port] = c.proto
		}
	}
	return needed
}

func publicListen(listen string) (bool, error) {
	switch {
	case listen == "", listen == "*":
		return true, nil
	case strings.EqualFold(strings.TrimSuffix(listen, "."), "localhost"):
		return false, nil
	}
	if strings.HasPrefix(listen, "[") && strings.HasSuffix(listen, "]") {
		listen = listen[1 : len(listen)-1]
	}
	addr, err := netip.ParseAddr(listen)
	if err != nil {
		return false, errors.New("не удалось определить адрес входа")
	}
	return !addr.Unmap().IsLoopback(), nil
}

func (a *API) ports() (portPlan, error) {
	if a.Store == nil || a.Store.DB() == nil {
		return nil, errors.New("БД недоступна")
	}
	ports := portPlan{
		{80, "tcp", "", sitePort}, {443, "tcp", "", sitePort},
		{8080, "tcp", "панель", servicePort}, {8081, "tcp", "nginx", servicePort},
		{9443, "tcp", "tls-dispatcher", servicePort}, {62789, "tcp", "api", servicePort},
	}
	// Сканируем флаги как bool: неизвестное значение не равно выключенному входу.
	rows, err := a.Store.DB().Query(`SELECT tag,protocol,port,listen,enabled,hidden,settings FROM inbounds`)
	bad := errors.New("не удалось прочитать inbounds")
	if err != nil {
		return nil, bad
	}
	defer rows.Close()
	for rows.Next() {
		var tag, protocol, listen, settings string
		var port int
		var enabled, hidden bool
		if rows.Scan(&tag, &protocol, &port, &listen, &enabled, &hidden, &settings) != nil {
			return nil, bad
		}
		listen = strings.TrimSpace(listen)
		if !enabled || strings.HasPrefix(listen, "/") || strings.HasPrefix(listen, "@") {
			continue
		}
		if tag == "" || protocol == "" {
			return nil, bad
		}
		public, err := publicListen(listen)
		if err != nil {
			return nil, err
		}
		use, transport := clientPort, "tcp"
		switch {
		case tag == "api-in" || tag == "api" || tag == "tls-dispatcher" || tag == a.DispatcherTag:
			use = servicePort
		case protocol == "hysteria2" || protocol == "hysteria":
			use, transport = hy2Port, "udp"
		case protocol == "shadowsocks" || protocol == "dokodemo-door":
			var cfg struct {
				Network string `json:"network"`
			}
			if settings != "" && json.Unmarshal([]byte(settings), &cfg) != nil {
				return nil, bad
			}
			switch cfg.Network {
			case "", "tcp":
			case "udp":
				transport = "udp"
			case "tcp,udp", "udp,tcp":
				transport = firewall.Both
			default:
				return nil, bad
			}
		case protocol == "vless" || protocol == "vmess" || protocol == "trojan":
		default:
			return nil, errors.New("неизвестный протокол входа")
		}
		if use != servicePort && (!public || hidden) {
			use = localPort
		}
		for _, proto := range strings.Split(transport, ",") {
			ports = append(ports, consumer{port, proto, tag, use})
		}
	}
	if rows.Err() != nil {
		return nil, bad
	}
	var port int
	var enabled bool
	if err := a.Store.DB().QueryRow(`SELECT port,enabled FROM awg_server WHERE id=1`).Scan(&port, &enabled); err != nil {
		return nil, errors.New("не удалось прочитать awg_server")
	}
	if enabled {
		ports = append(ports, consumer{port, "udp", "", awgPort})
	}
	for _, c := range ports {
		if c.port < 1 || c.port > 65535 {
			return nil, fmt.Errorf("некорректный порт в БД: %d", c.port)
		}
	}
	return ports, nil
}

func (a *API) plan() (portPlan, int, error) {
	ports, err := a.ports()
	if err != nil {
		return nil, 0, err
	}
	var installed string
	if a.InstalledSSH != nil {
		installed = a.InstalledSSH()
	}
	v, err := a.Store.GetSettingChecked("ssh_port", installed)
	if err == nil && installed != "" && installed != v {
		return nil, 0, errors.New("SSH-порт установки не совпадает с БД")
	}

	p, e := strconv.Atoi(v)
	if err != nil || e != nil || p < 1 || p > 65535 || v != strconv.Itoa(p) {
		return nil, 0, errors.New("не удалось определить SSH-порт мастера")
	}
	for _, port := range []int{22, p} {
		ports = append(ports, consumer{port, "tcp", "", sshPort})
	}
	return ports, p, nil
}

func (a *API) ufwPlan(withSite bool) (map[int]string, int, error) {
	ports, ssh, err := a.plan()
	if err != nil {
		return nil, 0, err
	}
	needed := ports.needed(withSite)
	for _, c := range ports {
		if c.use == servicePort && (needed[c.port] == "tcp" || needed[c.port] == firewall.Both) {
			return nil, 0, fmt.Errorf("%d/tcp: служебный порт", c.port)
		}
	}
	return needed, ssh, nil
}

// CoverTarget сверяет выбранный вход и занятость TCP по одному плану.
func (a *API) CoverTarget(tag string, port int) error {
	ports, _, err := a.plan()
	if err != nil {
		return err
	}
	for _, c := range ports {
		if c.use == hy2Port && c.tag == tag && c.port == port {
			return ports.coverConflict(port)
		}
	}
	return errors.New("не подтверждён публичный вход Hysteria2 на выбранном UDP-порту")
}

// CoverConflict не требует работающего UDP-входа при снятии покрытия.
func (a *API) CoverConflict(port int) error {
	ports, _, err := a.plan()
	if err != nil {
		return err
	}
	return ports.coverConflict(port)
}

func (ports portPlan) coverConflict(port int) error {
	if port < 1 || port > 65535 {
		return errors.New("некорректный TCP-порт")
	}
	for _, c := range ports {
		if c.port == port && c.proto == "tcp" {
			return fmt.Errorf("%d/tcp занят: %s", port, c.use)
		}
	}
	configured, err := configuredSSH()
	if err != nil {
		return err
	}
	if configured[port] {
		return sshConflict(port)
	}
	// Отсутствие UFW не отменяет проверку sshd. Состояние off покажет проверка сайта.
	if _, err := exec.LookPath("ufw"); errors.Is(err, exec.ErrNotFound) {
		return nil
	}
	state, err := firewall.Inspect()
	if err != nil {
		if strings.TrimSpace(state.Status) == "Status: inactive" {
			return nil
		}
		return err
	}
	if markedSSH(state, port) {
		return sshConflict(port)
	}
	return nil
}

func configuredSSH() (map[int]bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sshd", "-T")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	unknown := errors.New("не удалось определить резервные порты SSH")
	if err != nil {
		return nil, unknown
	}
	ports := map[int]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "port" && fields[0] != "listenaddress" {
			continue
		}
		if len(fields) != 2 {
			return nil, unknown
		}
		value := fields[1]
		if fields[0] == "listenaddress" {
			_, value, err = net.SplitHostPort(value)
			if err != nil {
				return nil, unknown
			}
		}
		p, err := strconv.ParseUint(value, 10, 16)
		if err != nil || p == 0 {
			return nil, unknown
		}
		ports[int(p)] = true
	}
	if len(ports) == 0 {
		return nil, unknown
	}
	return ports, nil
}

func sshConflict(port int) error {
	return fmt.Errorf("%d/tcp зарезервирован для SSH", port)
}

// Audit возвращает отсортированный список замечаний. Сравниваем два прохода
// по одному снимку, не разбирая ни текст ошибок, ни профили и диапазоны UFW.
func auditIssues(state firewall.Snapshot, needed map[int]string, ssh int) string {
	_, issue := state.Audit(needed, ssh)
	if issue != nil {
		return issue.Error()
	}
	return ""
}

func markedSSH(state firewall.Snapshot, port int) bool {
	if !strings.Contains(state.Status, "XKIT:ssh") {
		return false
	}
	// Если назначение порта резервным ничего не меняет, он уже защищён.
	tcp := map[int]string{port: "tcp"}
	return auditIssues(state, tcp, 0) == auditIssues(state, tcp, port)
}

// Нулевой порт означает, что снимок уже проверен и Reconcile вызывать нельзя.
func inspectPlan(needed map[int]string, ssh int, cleanLegacy bool) (firewall.Snapshot, int, error) {
	state, err := firewall.Inspect()
	if err != nil {
		return state, 0, err
	}
	configured, err := configuredSSH()
	if err != nil {
		return state, 0, err
	}
	for p, proto := range needed {
		if proto != "udp" && (p == 22 || p == ssh || configured[p] || markedSSH(state, p)) {
			return state, 0, sshConflict(p)
		}
	}
	// При повторном чтении Reconcile защищает только один порт сверх 22.
	configured[ssh] = true
	delete(configured, 22)
	if len(configured) > 1 {
		if _, issue := state.Audit(needed, ssh); issue != nil && (cleanLegacy || !onlyDeferredLegacy(state, needed, ssh)) {
			return state, 0, errors.New("UFW: несколько нестандартных портов SSH. Проверьте правила вручную")
		}
		return state, 0, nil
	}
	for p := range configured {
		ssh = p
	}
	return state, ssh, nil
}

// Audit всегда учитывает полную очистку legacy. При обычном Sync старый
// TCP удаляется лишь при переходе на UDP на том же порту.
func onlyDeferredLegacy(state firewall.Snapshot, needed map[int]string, ssh int) bool {
	before := auditIssues(state, nil, 0)
	staleTCP := func(p int) bool {
		return p != ssh && auditIssues(state, nil, p) != before
	}
	for p, protocols := range needed {
		for _, proto := range strings.Split(protocols, ",") {
			if _, err := state.Check(p, proto); err != nil {
				return false
			}
		}
		if protocols == "udp" && staleTCP(p) {
			return false
		}
	}
	for _, key := range state.AutoPorts() {
		port, proto, _ := strings.Cut(key, "/")
		p, err := strconv.Atoi(port)
		if err != nil {
			return false
		}
		if needed[p] != firewall.Both && needed[p] != proto && (proto == "udp" || staleTCP(p)) {
			return false
		}
	}
	return true
}
