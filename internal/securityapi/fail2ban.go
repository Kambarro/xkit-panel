// Package securityapi — защита периметра: fail2ban (этап 1.4, шаг 2.6).
// Логика перенесена из internal/api; SSH-исполнение на ноде передаётся
// функцией (живёт в домене нод), чтобы пакет не тянул node-зависимости.
package securityapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os/exec"
	"strings"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
)

// API — обработчики домена безопасности.
type API struct {
	Store     *store.Store
	sshFn     func(host, script string) (string, error)
	checkNode func(context.Context, store.Node) (NodeSecurity, error)
	// afDomain — домен мастера (для camo-сайта); accessor, т.к. меняется в рантайме.
	afDomain func() string
}

// Deps — зависимости домена.
type Deps struct {
	Store     *store.Store
	Domain    func() string
	CheckNode func(context.Context, store.Node) (NodeSecurity, error)
	// SSH — выполнение скрипта на ноде (root@host); nil = операции с нодами
	// вернут ошибку «ssh недоступен».
	SSH func(host, script string) (string, error)
}

// New — конструктор.
func New(d Deps) *API {
	return &API{Store: d.Store, sshFn: d.SSH, afDomain: d.Domain, checkNode: d.CheckNode}
}

func (a *API) ssh(host, script string) (string, error) {
	if a.sshFn == nil {
		return "", fmt.Errorf("ssh недоступен")
	}
	return a.sshFn(host, script)
}

const nodeSessionPython = `try:
    src, sport, dst, port = os.environ.get('SSH_CONNECTION', '').split(' ')
    peer, local_ip = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if '%' in src + dst or peer.version != local_ip.version:
        raise ValueError
    peer = getattr(peer, 'ipv4_mapped', None) or peer
    if any(ip.is_unspecified or ip.is_multicast for ip in (peer, local_ip)):
        raise ValueError
    for value in (sport, port):
        if not re.fullmatch('[1-9][0-9]{0,4}', value) or int(value) > 65535:
            raise ValueError
    if sys.argv[1] and port != sys.argv[1]:
        raise ValueError
except ValueError:
    sys.exit('F2B_FAIL: проверьте SSH_CONNECTION и SSH-порт ноды')

`

// F2bSetupScript — только для ноды; без аргумента порт берётся из SSH-сессии.
func F2bSetupScript(ports ...int) string {
	expected := ""
	if len(ports) > 1 {
		return "exit 1"
	}
	if len(ports) == 1 {
		expected = fmt.Sprint(ports[0])
	}
	return `set -e
python3 -I - '` + expected + `' <<'PY'
` + nodeJailPython + `
` + nodeSessionPython + packagePython + `
fresh = not shutil.which(client)
if fresh:
    if os.path.lexists(base):
        sys.exit('F2B_FAIL: конфигурация без клиента, проверьте Fail2ban вручную')
    install_fresh(base, update=True)

def verify_boot():
    if f2b_run('systemctl', 'is-enabled', 'fail2ban').stdout.strip() != 'enabled':
        sys.exit('F2B_FAIL: автозапуск Fail2ban не подтверждён')

def verify_nft_action(expected=None):
    actions = [a for a in active_actions() if a == 'nftables' or a.startswith('nftables-')]
    if not actions:
        return
    jail = f2b_run(client, 'status', 'sshd')
    ports, tcp, data = {}, {}, {}
    for action in actions:
        ports[action], tcp[action] = action_properties(action)
    ` + strings.ReplaceAll(strings.TrimSpace(inspectNFTPython), "\n", "\n    ") + `
    bans = [ipaddress.ip_address(a) for a in f2b_run(client, 'get', 'sshd', 'banip').stdout.split()]
    if peer in bans:
        install_error('адрес текущей SSH-сессии под баном, проверьте доступ вручную')
    if (len(actions) != 1 or data.get('nft') not in ('verified', 'pending') or
            sorted(map(str, bans)) != data.get('members', []) or
            expected is not None and ports[actions[0]] != expected):
        install_error('проверьте действие sshd и действующие баны в nftables вручную')

state, old = open_jail(peer, fresh)
if not fresh:
    verify_boot()
    verify_nft_action()
new = config.format(port=port, peer=peer).encode()
if old is not None and re.sub(b'(?m)^port = [0-9]+$', b'port = '+port.encode(), old) != new:
    sys.exit(conflict)
if new != old:
    replace(old, new)
reloading = False
started = False
try:
    f2b_run(client, '-t')
    if fresh:
        f2b_run('systemctl', 'enable', 'fail2ban')
    if state == 3:
        f2b_run('systemctl', 'start', 'fail2ban')
        started = True
    elif new != old:
        reloading = True
        f2b_run(client, 'reload', 'sshd')
    verify_jail(port)
    verify_nft_action(port)
    f2b_run('systemctl', 'is-active', '--quiet', 'fail2ban')
    verify_boot()
except (SystemExit, Exception):
    # После первого запуска нет прежней конфигурации для отката работающей службы.
    if new != old and not started:
        replace(new, old)
        if reloading:
            f2b_run(client, '-t')
            f2b_run(client, 'reload', 'sshd')
    raise
print('F2B_OK')
PY`
}

// Installation and the SSH supervisor must agree on ownership and action ports.
const nodeJailPython = fail2banDefaultsPython + `import configparser, fcntl, ipaddress, os, re, shutil, subprocess, sys, tempfile, time
from pathlib import Path

def f2b_run(*args, check=True):
    p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, timeout=f2b_timeout)
    if check and p.returncode:
        sys.exit('F2B_FAIL: ' + ' '.join(args))
    return p

f2b_timeout = None
base = Path('/etc/fail2ban')
jails = base / 'jail.d'
managed = jails / 'xkit-node-sshd.local'
client = 'fail2ban-client'

config = '''# XKIT node
[sshd]
enabled = true
backend = systemd
mode = aggressive
maxretry = 5
findtime = 10m
bantime = 5m
bantime.increment = true
bantime.factor = 12
bantime.maxtime = -1
port = {port}
ignoreip = 127.0.0.1/8 ::1 {peer}
'''
conflict = 'F2B_FAIL: обнаружены настройки владельца, проверьте jail sshd вручную'
# Только точный старый шаблон XKIT можно перекрыть, сам jail.local не меняем.
legacy = b"""[DEFAULT]
maxretry = 5
findtime = 10m
bantime  = 5m
bantime.increment = true
bantime.factor = 12
bantime.maxtime = -1
backend = systemd

[sshd]
enabled = true
port    = 22
mode    = aggressive
"""
def check_policy():
    if base.is_symlink() or jails.is_symlink() or managed.is_symlink():
        sys.exit(conflict)
    local = base / 'jail.local'
    for path in [local, *jails.glob('*.conf'), *jails.glob('*.local')]:
        if path == managed:
            continue
        if path.is_symlink():
            sys.exit(conflict)
        if not path.exists():
            continue
        data = path.read_bytes()
        if path == local and data == legacy:
            continue
        if path.name == 'defaults-debian.conf':
            if not stock_defaults(path):
                sys.exit(conflict)
            continue
        policy = configparser.RawConfigParser()
        try:
            policy.read_string(data.decode())
        except (ValueError, configparser.Error):
            sys.exit(conflict)
        if policy.defaults() or policy.has_section('INCLUDES'):
            sys.exit(conflict)
        if policy.has_section('sshd'):
            sys.exit(conflict)

def open_jail(peer, fresh):
    # Keep the directory locked until this short-lived process exits.
    lock = os.open(jails, os.O_DIRECTORY | os.O_NOFOLLOW)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    check_policy()
    state = f2b_run('systemctl', 'is-active', '--quiet', 'fail2ban', check=False).returncode
    if state and not (fresh and state == 3):
        sys.exit('F2B_FAIL: проверьте состояние Fail2ban и доступ по SSH перед запуском')
    if not state:
        bans = f2b_run(client, 'get', 'sshd', 'banip').stdout.split()
        if any(peer in ipaddress.ip_network(ip, strict=False) for ip in bans):
            sys.exit('F2B_FAIL: адрес текущей SSH-сессии под баном, проверьте доступ вручную')
    return state, managed.read_bytes() if managed.exists() else None

def replace(before, after):
    if after is None:
        if managed.is_symlink() or managed.read_bytes() != before:
            sys.exit(conflict)
        managed.unlink()
        return
    with tempfile.NamedTemporaryFile(dir=jails, delete=False) as tmp:
        tmp.write(after)
    try:
        if before is None:
            os.link(tmp.name, managed)
        elif managed.is_symlink() or managed.read_bytes() != before:
            sys.exit(conflict)
        else:
            os.replace(tmp.name, managed)
    finally:
        if os.path.exists(tmp.name):
            os.unlink(tmp.name)

` + actionPython + `
def verify_jail(port, migration=False):
    for _ in range(10):
        if not f2b_run(client, 'status', 'sshd', check=False).returncode:
            break
        time.sleep(0.25)
    else:
        sys.exit('F2B_FAIL: не активен jail sshd')
    actions = active_actions()
    if migration and len(actions) != 1:
        sys.exit(conflict)
    for action in actions:
        actual, is_tcp = action_properties(action)
        if is_tcp and (actual == port or migration and port == '22' and actual == 'ssh'):
            break
    else:
        sys.exit('F2B_FAIL: не подтверждён TCP-порт действия jail sshd')
`

// F2bMovePython is linked only into the legacy supervisor. Never install or
// start a service as a side effect of moving an existing management port.
const F2bMovePython = nodeJailPython + `
f2b_timeout = 5

class MigrationJail:
    def __init__(self, src):
        if not shutil.which(client):
            sys.exit('Fail2ban missing')
        self.peer = ipaddress.ip_address(src)
        _, self.original = open_jail(self.peer, False)
        if self.original not in (None, self.policy('22')):
            sys.exit(conflict)
        self.current = self.original
        self.pending = False
        f2b_run(client, '-t')
        self.verify('22')

    def policy(self, ports):
        return config.format(port=ports, peer=self.peer).encode()

    def protect(self, ports):
        target = self.original if ports == '22' else self.policy(ports)
        if ports != '22':
            check_policy()
        if self.current != target:
            replace(self.current, target)
            self.current = target
            self.pending = True
        if self.pending:
            self.check_current()
            f2b_run(client, '-t')
            f2b_run(client, 'reload', 'sshd')
        self.verify(ports)
        self.pending = False

    def check_current(self):
        check_policy()
        if managed.is_symlink() or (managed.read_bytes() if managed.exists() else None) != self.current:
            sys.exit(conflict)

    def verify(self, ports):
        self.check_current()
        verify_jail(ports, migration=True)
`

// fail2banStatus — GET /api/fail2ban: статус мастера (+ нод если ?node=id).
func (a *API) Fail2banStatus(w http.ResponseWriter, r *http.Request) {
	nodeID := r.URL.Query().Get("node")
	if r.URL.Query().Has("node") {
		if nodeID == "" || len(r.URL.Query()["node"]) != 1 {
			http.Error(w, "нужен идентификатор ноды", http.StatusBadRequest)
			return
		}
		result, err := a.CheckNodeSecurity(r.Context(), nodeID)
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "нода не найдена", http.StatusNotFound)
			return
		}
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			result.Detail = err.Error()
		}
		httpx.WriteJSON(w, result)
		return
	}
	httpx.WriteJSON(w, map[string]any{"master": MasterFail2ban(r.Context(), a.Store)})
}

// fail2banUnban — POST /api/fail2ban/unban {ip, node?}: разбанить IP.
func (a *API) Fail2banUnban(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP   string `json:"ip"`
		Node string `json:"node"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.IP == "" {
		http.Error(w, "ip обязателен", 400)
		return
	}
	// защита от инъекции: только настоящий IP (v4/v6) — в shell уходит после
	// строгого разбора, мусор вроде "abc" больше не доходит до fail2ban-client
	if net.ParseIP(req.IP) == nil {
		http.Error(w, "некорректный ip", 400)
		return
	}
	if req.Node != "" {
		var host string
		if err := a.Store.DB().QueryRow(`SELECT host FROM nodes WHERE id=?`, req.Node).Scan(&host); err != nil {
			http.Error(w, "нода не найдена", 404)
			return
		}
		out, err := a.ssh(host, "fail2ban-client set sshd unbanip "+req.IP)
		if err != nil {
			http.Error(w, "разбан: "+out, 500)
			return
		}
	} else {
		out, err := exec.Command("fail2ban-client", "set", "sshd", "unbanip", req.IP).CombinedOutput()
		if err != nil {
			http.Error(w, "разбан: "+string(out), 500)
			return
		}
	}
	a.Store.AddEvent("fail2ban", "ok", "разбанен IP "+req.IP, "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "unbanned": req.IP})
}

// fail2banSetupNode — POST /api/fail2ban/setup {node}: установить/настроить fail2ban на ноде.
func (a *API) Fail2banSetupNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Node string `json:"node"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	if req.Node == "" {
		http.Error(w, "node обязателен", 400)
		return
	}
	var host string
	var port int
	if err := a.Store.DB().QueryRow(`SELECT host, ssh_port FROM nodes WHERE id=?`, req.Node).Scan(&host, &port); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	if host == "" || port < 1 || port > 65535 {
		http.Error(w, "проверьте адрес и SSH-порт ноды", http.StatusConflict)
		return
	}
	out, err := a.ssh(host, F2bSetupScript(port))
	if err != nil || !strings.HasSuffix("\n"+strings.TrimSpace(out), "\nF2B_OK") {
		http.Error(w, "fail2ban на ноде: "+out, 500)
		return
	}
	a.Store.AddEvent("fail2ban", "ok", "fail2ban настроен на ноде "+req.Node, "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true})
}
