package nodesapi

// agent.go — SSH-доступ к нодам и лёгкий агент ноды (этап 1.4, шаг 2.7).
// Пакет — владелец SSH-канала: остальные домены получают его через Deps.SSH.
// Агент слушает 127.0.0.1:9101, публичного API нет — опрос идёт по SSH.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
)

const agentPort = 9101
const agentBinPath = "/usr/local/bin/xkit-agent"

var localAgentBin = agentBinPath

// nodeSSHKey — путь к SSH-ключу панели для нод.
var nodeSSHKey = func() string {
	return "/var/lib/xkit-panel/node_key"
}

// agentToken — токен агента ноды (хранится в БД nodes.agent_token).
func (a *API) AgentToken(nodeID string) string {
	var tok string
	a.Store.DB().QueryRow(`SELECT agent_token FROM nodes WHERE id=?`, nodeID).Scan(&tok)
	return tok
}

// sshToNode — выполнить команду на ноде по ключу панели.
func (a *API) SSH(host, remote string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return a.SSHContext(ctx, host, remote)
}

func (a *API) SSHContext(ctx context.Context, host, remote string) (string, error) {
	out, err := a.runNodeSSH(ctx, host, remote, true)
	return string(out), err
}

// SSHEnabledTarget pins a queued update to the exact endpoint confirmed by the owner.
// Never resolve the port a second time by host alone after the queue has started.
func (a *API) SSHEnabledTarget(ctx context.Context, id, host string, port int, remote string) (string, error) {
	return a.runEnabledSSH(ctx, id, host, port, remote, nil)
}

// DoctorSSH keeps the agent header out of both local and remote command lines.
func (a *API) DoctorSSH(n store.Node, script string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return a.DoctorCommand(ctx, n, script)
}

func (a *API) DoctorCommand(ctx context.Context, n store.Node, script string) (string, error) {
	return a.runEnabledSSH(ctx, n.ID, n.Host, n.SSHPort, "sh -s", strings.NewReader(script+"\n"))
}

func (a *API) runEnabledSSH(ctx context.Context, id, host string, port int, remote string, input *strings.Reader) (string, error) {
	if port < 1 || port > 65535 || (!camoDomainOK(host) && net.ParseIP(host) == nil) {
		return "", fmt.Errorf("изменился адрес ноды")
	}
	cmd := nodeCommand(ctx, host, port, "", remote)
	var out bytes.Buffer
	cmd.Stdout = &out
	if input != nil {
		cmd.Stdin = input
	} else {
		cmd.Stderr = &out
	}
	started := time.Now()
	if err := a.startEnabledTarget(ctx, id, host, port, cmd.Start); err != nil {
		return "", err
	}
	err := cmd.Wait()
	a.SSHHistory.record(sshEndpoint{id, host, port}, started, sshOutcome(ctx, err))
	return out.String(), err
}

func (a *API) startEnabledTarget(ctx context.Context, id, host string, port int, start func() error) error {
	// Hold the Store's sole connection against toggle/delete and endpoint changes through Start, never Wait.
	db := a.Store.DB()
	if db.Stats().MaxOpenConnections != 1 {
		return fmt.Errorf("не удалось исключить изменение ноды")
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	const query = `SELECT (SELECT count(*) FROM nodes WHERE host=n.host COLLATE NOCASE)
		FROM nodes AS n WHERE id=? AND enabled=1 AND host=? AND ssh_port=?`
	var count int
	if err := conn.QueryRowContext(ctx, query, id, host, port).Scan(&count); err != nil {
		return fmt.Errorf("изменился адрес ноды")
	}
	if count != 1 {
		return fmt.Errorf("неоднозначный адрес ноды")
	}
	return start()
}

func (a *API) runNodeSSH(ctx context.Context, host, remote string, combined bool) ([]byte, error) {
	cmd, endpoint := a.nodeSSHCommand(ctx, host, remote)
	started := time.Now()
	run := cmd.Output
	if combined {
		run = cmd.CombinedOutput
	}
	out, err := run()
	a.SSHHistory.record(endpoint, started, sshOutcome(ctx, err))
	return out, err
}

func (a *API) nodeSSHCommand(ctx context.Context, host, remote string) (*exec.Cmd, sshEndpoint) {
	var endpoint sshEndpoint
	// Не подставлять 22 или порт соседней ноды при неоднозначном адресе.
	const query = `SELECT min(id),min(host),min(ssh_port) FROM nodes WHERE host=? COLLATE NOCASE HAVING count(*)=1`
	if a.Store == nil || host == "" || a.Store.DB().QueryRowContext(ctx, query, host).Scan(&endpoint.id, &endpoint.host, &endpoint.port) != nil || endpoint.port < 1 || endpoint.port > 65535 {
		return &exec.Cmd{Err: fmt.Errorf("не подтверждены адрес и SSH-порт ноды")}, sshEndpoint{}
	}
	return nodeCommand(ctx, host, endpoint.port, "", remote), endpoint
}

func panelSSHArgs(flag string, port int, alias string) []string {
	return []string{"-F", "/dev/null", flag, strconv.Itoa(port), "-o", "HostKeyAlias=" + alias,
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + panelHosts, "-o", "GlobalKnownHostsFile=none", "-o", "UpdateHostKeys=no",
		"-o", "ControlPath=none", "-o", "IdentityFile=none", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none",
		"-o", "PreferredAuthentications=publickey", "-o", "BatchMode=yes", "-i", nodeSSHKey(), "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=12"}
}

func nodeCommand(ctx context.Context, host string, port int, alias, remote string) *exec.Cmd {
	if alias == "" {
		alias = nodeHostAlias(host, port)
	}
	args := panelSSHArgs("-p", port, alias)
	args = append(args, "-o", "HostName="+host, "root@"+host, remote)
	return exec.CommandContext(ctx, "ssh", args...)
}

// installAgent — залить бинарь агента на ноду + токен + systemd unit (идемпотентно).
// Вызывается при provision и по кнопке «Установить агент».
func (a *API) InstallAgent(nodeID, host string) error { return a.installAgent(nodeID, host, 0) }

// A repair must not follow a port change after the owner confirmed the node.
func (a *API) RepairAgent(n store.Node) error {
	if !n.Enabled || n.SSHPort < 1 {
		return fmt.Errorf("нода недоступна")
	}
	return a.installAgent(n.ID, n.Host, n.SSHPort)
}
func (a *API) installAgent(nodeID, host string, expected int) error {
	// При первой установке нода ещё выключена, но её SSH-порт уже сохранён.
	var port int
	var tok string
	err := a.Store.DB().QueryRow(`SELECT ssh_port,agent_token FROM nodes WHERE id=? AND host=? AND (?=0 OR (enabled=1 AND ssh_port=?))`, nodeID, host, expected, expected).Scan(&port, &tok)
	if err != nil || host == "" || port < 1 || port > 65535 {
		return fmt.Errorf("не подтверждены адрес и SSH-порт ноды")
	}
	if tok == "" {
		b := make([]byte, 24)
		rand.Read(b)
		tok = hex.EncodeToString(b)
		// токен пишется в БД до заливки на ноду: иначе агент получит токен,
		// которого нет в мастере → auth-рассинхрон. Ошибка — отказ установки.
		if err := a.exec(`UPDATE nodes SET agent_token=? WHERE id=?`, tok, nodeID); err != nil {
			return fmt.Errorf("save agent token: %w", err)
		}
	}
	// бинарь агента на мастере (кладётся при сборке/установке панели)
	if _, err := os.Stat(localAgentBin); err != nil {
		return fmt.Errorf("бинарь агента не найден на мастере (%s): соберите cmd/agent", localAgentBin)
	}
	// scp бинарь во временный путь (запущенный бинарь нельзя перезаписать — text file busy)
	tmpBin := "/tmp/xkit-agent-new"
	if expected != 0 {
		tmpBin = "/root/.xkit-agent-" + rand.Text()
	}
	scpArgs := panelSSHArgs("-P", port, nodeHostAlias(host, port))
	scpArgs = append(scpArgs, localAgentBin, scpTarget("root", host, tmpBin))
	if strings.ContainsAny(tok, "'\r\n\x00") {
		return fmt.Errorf("неверный формат токена агента")
	}
	upload, stop := context.WithTimeout(context.Background(), 90*time.Second)
	defer stop()
	run := func(cmdContext context.Context, cmd *exec.Cmd) error {
		if expected == 0 {
			return cmd.Run()
		}
		if err := a.startEnabledTarget(cmdContext, nodeID, host, port, cmd.Start); err != nil {
			return err
		}
		return cmd.Wait()
	}
	if err := run(upload, exec.CommandContext(upload, "scp", scpArgs...)); err != nil {
		return fmt.Errorf("scp agent: %w", err)
	}
	// токен + unit + запуск (остановить старый → заменить бинарь → запустить)
	setup := fmt.Sprintf(`set -e
umask 077
mkdir -p /etc/xkit-agent
echo '%s' > /etc/xkit-agent/token
chmod 600 /etc/xkit-agent/token
umask 022
install -m755 %s %s.next
mv -f %s.next %s
rm -f %s
cat > /etc/systemd/system/xkit-agent.service << 'XEOF'
[Unit]
Description=XKIT node agent (metrics + AWG cascade, localhost only)
After=network.target
[Service]
Type=simple
ExecStart=%s
Restart=on-failure
RestartSec=3
Environment=XKIT_AGENT_ADDR=127.0.0.1:%d
[Install]
WantedBy=multi-user.target
XEOF
systemctl daemon-reload
systemctl enable --now xkit-agent >/dev/null 2>&1
systemctl restart xkit-agent
sleep 1
systemctl is-active xkit-agent`, tok, tmpBin, agentBinPath, agentBinPath, agentBinPath, tmpBin, agentBinPath, agentPort)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := nodeCommand(ctx, host, port, "", "sh -s")
	cmd.Stdin = strings.NewReader(setup + "\n")
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := run(ctx, cmd); err != nil {
		return fmt.Errorf("agent setup: %w", err)
	}
	if strings.TrimSpace(out.String()) != "active" {
		return fmt.Errorf("agent не запустился")
	}
	// установка фактически завершена и проверена (is-active=active выше):
	// флаг agent_installed — статусный, ошибка его записи не отменяет успех.
	_ = a.exec(`UPDATE nodes SET agent_installed=1 WHERE id=?`, nodeID)
	return nil
}

// fetchAgentMetrics — SSH-туннель к агенту ноды → GET /metrics.
// Локальный проброс порта: ssh -L 127.0.0.1:<lp>:127.0.0.1:9101, затем curl через него.
func (a *API) FetchAgentMetrics(ctx context.Context, host, token string) (map[string]any, error) {
	// одноразовый SSH с удалённым curl (проще чем туннель: агент на localhost ноды,
	// выполняем curl прямо на ноде через SSH — без проброса порта)
	remote := fmt.Sprintf("curl -s --max-time 8 -H 'X-Agent-Token: %s' http://127.0.0.1:%d/metrics", token, agentPort)
	out, err := a.SSH(host, remote)
	if err != nil {
		return nil, fmt.Errorf("ssh agent metrics: %v: %s", err, out)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &m); err != nil {
		return nil, fmt.Errorf("agent metrics decode: %v (raw: %s)", err, out[:min(120, len(out))])
	}
	return m, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// GET /api/nodes/agent?id — метрики ноды изнутри (через агента).
func (a *API) AgentMetrics(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	var host string
	var installed int
	if err := a.Store.DB().QueryRow(`SELECT host,agent_installed FROM nodes WHERE id=?`, id).Scan(&host, &installed); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	if installed == 0 {
		httpx.WriteJSON(w, map[string]any{"installed": false, "hint": "агент не установлен — нажмите «Установить агент»"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	m, err := a.FetchAgentMetrics(ctx, host, a.AgentToken(id))
	if err != nil {
		httpx.WriteJSON(w, map[string]any{"installed": true, "error": err.Error()})
		return
	}
	m["installed"] = true
	httpx.WriteJSON(w, m)
}

// POST /api/nodes/agent/install {id} — установить/переустановить агент на ноде.
func (a *API) AgentInstall(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	var host string
	if err := a.Store.DB().QueryRow(`SELECT host FROM nodes WHERE id=?`, req.ID).Scan(&host); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	if err := a.InstallAgent(req.ID, host); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	a.Store.AddEvent("node_agent", "ok", "агент установлен на ноде "+req.ID, "{}")
	httpx.WriteJSON(w, map[string]any{"ok": true, "id": req.ID})
}
