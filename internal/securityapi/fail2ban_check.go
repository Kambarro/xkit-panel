package securityapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/systemapi"
)

// Запрашиваем свойства активного действия, не текст конфигурации jail.
const actionPython = `
def active_actions():
    raw = f2b_run(client, 'get', 'sshd', 'actions').stdout.strip()
    if raw == 'No actions for jail sshd':
        return []
    return raw.rsplit(':', 1)[-1].replace(',', ' ').split()

def action_property(action, key):
    result = f2b_run(client, 'get', 'sshd', 'action', action, key, check=False)
    return result.stdout.strip() if not result.returncode else ''

def action_properties(action):
    def read_pair():
        port = action_property(action, 'port')
        return port, action_property(action, 'protocol') if port else ''

    # При reload имя может сохраниться. Первое значение порта оставляем для диагностики.
    port, protocol = read_pair()
    if not protocol or (port, protocol) != read_pair():
        return port, False
    protocols = protocol.lower().replace(',', ' ').split()
    return port, 'tcp' in protocols and all(p in ('tcp', 'udp') for p in protocols)
`

// Один снимок на SSH-сессию. Из отказавших команд не берём даже stdout.
const inspectPython = `import json, os, shutil, subprocess, time
os.environ['LC_ALL'] = 'C'
client = 'fail2ban-client'
deadline = time.monotonic() + 5

def f2b_run(*args, check=True):
    try:
        left = deadline - time.monotonic()
        if left > 0:
            p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=min(2, left))
            if not p.returncode and len(p.stdout) <= 262144:
                return p
            if p.returncode:
                return subprocess.CompletedProcess(args, p.returncode, '')
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        pass
    return subprocess.CompletedProcess(args, 1, '')
` + actionPython + `
active = f2b_run('systemctl', 'is-active', '--quiet', 'fail2ban')
boot = f2b_run('systemctl', 'is-enabled', 'fail2ban')
jail = f2b_run(client, 'status', 'sshd')
actions = active_actions() if not jail.returncode else []
ports, tcp = {}, {}
if len(actions) <= 8:
    for action in actions:
        ports[action], is_tcp = action_properties(action)
        if ports[action]:
            tcp[action] = is_tcp
data = dict(service_active=not active.returncode, enabled=boot.stdout.strip() == 'enabled',
            service_unknown=active.returncode not in (0, 3, 4) and bool(shutil.which(client) or shutil.which('systemctl')),
            jail_active=not jail.returncode, status=jail.stdout, ports=ports, tcp=tcp)
`

type Fail2banAction struct {
	Name string `json:"name"`
	Port string `json:"port"`
	TCP  bool   `json:"tcp"`
}

type Fail2banState struct {
	RepairBlock     string           `json:"repair_block,omitempty"`
	Repairable      bool             `json:"repairable,omitempty"`
	Jail            string           `json:"jail"`
	Running         bool             `json:"running"`
	ServiceActive   bool             `json:"service_active"`
	JailActive      bool             `json:"jail_active"`
	Enabled         bool             `json:"enabled"`
	SSHPort         int              `json:"ssh_port"`
	Actions         []Fail2banAction `json:"actions"`
	PortMatch       bool             `json:"port_match"`
	Protected       bool             `json:"protected"`
	Detail          string           `json:"detail"`
	Banned          []string         `json:"banned"`
	TotalBanned     int              `json:"total_banned"`
	TotalFailed     int              `json:"total_failed"`
	CurrentlyBanned int              `json:"currently_banned"`
	CurrentlyFailed int              `json:"currently_failed"`
}

type Fail2banSnapshot struct {
	ServiceUnknown bool              `json:"service_unknown"`
	NFTAction      string            `json:"nft_action"`
	BanFamily      string            `json:"ban_family"`
	NFT            string            `json:"nft"`
	Members        []string          `json:"members"`
	ServiceActive  bool              `json:"service_active"`
	Enabled        bool              `json:"enabled"`
	JailActive     bool              `json:"jail_active"`
	Status         string            `json:"status"`
	Ports          map[string]string `json:"ports"`
	TCP            map[string]bool   `json:"tcp"`
}

// Check использует уже проверенную SSH-сессию ноды, но не разрешает ремонт мастера.
func (s Fail2banSnapshot) Check(port int) Fail2banState {
	return (masterReport{Fail2banSnapshot: s}).state(port, false)
}

func (s Fail2banSnapshot) actionState(port int) Fail2banState {
	f := Fail2banState{Jail: "sshd", ServiceActive: s.ServiceActive, JailActive: s.JailActive, Enabled: s.Enabled, SSHPort: port, Actions: []Fail2banAction{}, Banned: []string{}}
	var seenCount, seenList, invalidBans bool
	if s.JailActive {
		for _, line := range strings.Split(s.Status, "\n") {
			key, value, _ := strings.Cut(line, ":")
			value = strings.TrimSpace(value)
			switch strings.TrimLeft(key, " \t|`-") {
			case "Banned IP list":
				invalidBans = invalidBans || seenList
				seenList = true
				for _, ip := range strings.Fields(value) {
					addr, err := netip.ParseAddr(ip)
					if err != nil || addr.Zone() != "" {
						invalidBans = true
						continue
					}
					f.Banned = append(f.Banned, addr.String())
				}
			case "Currently banned":
				count, err := strconv.ParseUint(value, 10, 31)
				invalidBans = invalidBans || seenCount || err != nil
				seenCount = true
				if err == nil {
					f.CurrentlyBanned = int(count)
				}
			case "Currently failed":
				f.CurrentlyFailed, _ = strconv.Atoi(value)
			case "Total banned":
				f.TotalBanned, _ = strconv.Atoi(value)
			case "Total failed":
				f.TotalFailed, _ = strconv.Atoi(value)
			}
		}
	}
	var actual []string
	for _, action := range slices.Sorted(maps.Keys(s.Ports)) {
		raw := s.Ports[action]
		f.Actions = append(f.Actions, Fail2banAction{action, raw, s.TCP[action]})
		if !s.TCP[action] || s.NFTAction != "" && action != s.NFTAction {
			continue
		}
		for _, p := range strings.Split(raw, ",") {
			p = strings.TrimSpace(p)
			if p == "ssh" {
				p = "22"
			}
			if v, err := strconv.ParseUint(p, 10, 16); err == nil && v != 0 {
				actual = append(actual, p)
				f.PortMatch = f.PortMatch || int(v) == port
			}
		}
	}
	f.Running = f.ServiceActive && f.JailActive
	f.Protected = f.Running && f.Enabled && f.PortMatch
	var problems []string
	if invalidBans || !seenCount && (s.NFT == "verified" || s.NFT == "pending") {
		f.Protected = false
		f.RepairBlock = "f2b_bans"
		problems = append(problems, "Не удалось сверить список банов sshd")
	}
	if !f.ServiceActive {
		problems = append(problems, "служба не активна или недоступна")
	}
	if !f.Enabled {
		problems = append(problems, "автозапуск не подтверждён")
	}
	if !f.JailActive {
		problems = append(problems, "jail sshd не активен или недоступен")
	}
	switch {
	case port == 0:
		problems = append(problems, "не подтверждён сохранённый порт SSH")
	case len(actual) == 0:
		problems = append(problems, fmt.Sprintf("нет подтверждённого действия sshd для SSH %d/TCP", port))
	case !f.PortMatch:
		problems = append(problems, fmt.Sprintf("SSH %d, TCP-порт действия sshd: %s", port, strings.Join(actual, ",")))
	}
	f.Detail = strings.Join(problems, "; ")
	if f.Protected {
		f.Detail = fmt.Sprintf("Служба и автозапуск активны, jail sshd защищает SSH %d", port)
	}
	return f
}

var masterPortFile = systemapi.SSHPortFromFile
var masterFail2banDir = "/etc/fail2ban"

func MasterSSHPort(st *store.Store) string {
	file := masterPortFile()
	if st == nil {
		return file
	}
	saved := st.GetSetting("ssh_port", "")
	if saved == "" {
		return file
	}
	if file != "" && saved != file {
		return ""
	}
	return saved
}

func MasterFail2ban(ctx context.Context, st *store.Store) Fail2banState {
	return inspectMaster(ctx, st, "").Fail2banState
}

func inspectMaster(ctx context.Context, st *store.Store, candidate string) masterInspection {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	file := masterPortFile()
	var saved, dir string
	if st != nil {
		_ = st.DB().QueryRowContext(ctx, "SELECT value FROM settings WHERE key='ssh_port'").Scan(&saved)
	}
	switch {
	case saved == "":
		saved = file
	case file == "":
	case saved != file:
		saved = ""
	default:
		dir = masterFail2banDir
	}
	return inspectMasterAt(ctx, saved, dir, candidate)
}

func masterProtection(ctx context.Context, saved string) Fail2banState {
	// Только bootstrap: результат запуска jail, не диагноз защиты в Докторе.
	return inspectMasterAt(ctx, saved, "", "").bootstrapState()
}

func (s masterInspection) bootstrapState() Fail2banState {
	if s.RepairBlock == "f2b_check" {
		return s.Fail2banState
	}
	switch s.report.NFT {
	case "", "verified", "pending":
		return s.report.actionState(s.SSHPort)
	case "missing":
		if s.report.NFTAction == "" {
			return s.report.actionState(s.SSHPort)
		}
	}
	return s.Fail2banState
}

func inspectMasterAt(ctx context.Context, saved, dir, candidate string) masterInspection {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	n, _ := strconv.ParseUint(saved, 10, 16)
	if strconv.FormatUint(n, 10) != saved {
		n = 0
	}
	if n == 0 {
		dir = ""
	}
	fail := masterInspection{Fail2banState: Fail2banState{Jail: "sshd", SSHPort: int(n), RepairBlock: "f2b_check"}}
	select {
	case securitySlots <- struct{}{}:
		defer func() { <-securitySlots }()
	case <-ctx.Done():
		fail.Detail = "Время проверки Fail2ban истекло"
		return fail
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-c", inspectPython+masterNFTPython+inspectNFTPython+inspectMasterPython, strconv.Itoa(int(n)), dir, candidate)
	cmd.WaitDelay = 250 * time.Millisecond
	var snapshot masterReport
	if raw, err := cmd.Output(); err != nil || json.Unmarshal(raw, &snapshot) != nil || ctx.Err() != nil {
		fail.Detail = "Не удалось проверить Fail2ban"
		return fail
	}
	return masterInspection{snapshot.state(int(n), true), snapshot}
}

// SSH_CONNECTION проверяется до чтения состояния, в той же сессии.
func NodeSecurityScript(ssh int) string {
	return "python3 -I - " + strconv.Itoa(ssh) + " <<'PY'\nimport ipaddress, os, re, sys\n" + nodeSessionPython + inspectPython + `
data.update(connection=os.environ['SSH_CONNECTION'],
            inventory=f2b_run('ip', '-j', 'addr', 'show', 'up').stdout,
            ufw=f2b_run('ufw', 'status', 'verbose').stdout)
` + inspectNFTPython + `
print(json.dumps(data))
PY`
}

type NodeSecurity struct {
	Node string `json:"node"`
	Fail2banState
	UFW NodeFirewall `json:"ufw"`
}

type NodeFirewall struct {
	RepairBlock string `json:"repair_block,omitempty"`
	Repairable  bool   `json:"repairable,omitempty"`
	Active      bool   `json:"active"`
	OK          bool   `json:"ok"`
	Detail      string `json:"detail"`
}

var securitySlots = make(chan struct{}, 4)

func (a *API) CheckNodeSecurity(ctx context.Context, id string) (NodeSecurity, error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	fail := NodeSecurity{Node: id}
	var n store.Node
	n.ID = id
	if err := a.Store.DB().QueryRowContext(ctx, `SELECT host,ssh_port,port,tunnel FROM nodes WHERE id=?`, id).Scan(&n.Host, &n.SSHPort, &n.Port, &n.Tunnel); err != nil {
		if err == sql.ErrNoRows {
			return fail, err
		}
		return fail, errors.New("не удалось прочитать параметры ноды")
	}
	if id == "" || n.Host == "" || n.SSHPort < 1 || n.SSHPort > 65535 || a.checkNode == nil {
		return fail, errors.New("не подтверждены адрес и SSH-порт ноды")
	}
	select {
	case securitySlots <- struct{}{}:
		defer func() { <-securitySlots }()
	case <-ctx.Done():
		return fail, ctx.Err()
	}
	result, err := a.checkNode(ctx, n)
	if ctx.Err() != nil {
		return fail, ctx.Err()
	}
	if err != nil {
		return fail, err
	}
	return result, nil
}
