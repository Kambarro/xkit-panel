package nodesapi

// manage.go — управление нодой (этап 1.4, шаг 2.7): перезагрузка, версии и
// обновление xray/агента, health-check. Всё через SSH-канал пакета.
// Парная версия xray и валидатор версии приходят из api (единый инвариант).

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/xrayupdate"
)

// Release — релиз GitHub (для списка версий xray на ноде).
type Release struct {
	Tag        string
	Prerelease bool
}

func (a *API) Reboot(w http.ResponseWriter, r *http.Request) {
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
	// nohup reboot чтобы SSH успел ответить до разрыва соединения.
	// Q-3 (аудит): sleep — осознанная пауза демона, не синхронизация: даём
	// HTTP-ответу уйти клиенту до того, как SSH-команда reboot оборвёт сессию ноды.
	go func() {
		time.Sleep(300 * time.Millisecond)
		a.SSH(host, "nohup bash -c 'sleep 1; reboot' >/dev/null 2>&1 &")
	}()
	a.Store.AddEvent("node_reboot", "ok", "нода "+req.ID+" перезагружается", fmt.Sprintf(`{"node":%q}`, req.ID))
	httpx.WriteJSON(w, map[string]any{"ok": true, "id": req.ID, "rebooting": true})
}

func (a *API) Versions(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	var host string
	if err := a.Store.DB().QueryRow(`SELECT host FROM nodes WHERE id=?`, id).Scan(&host); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	// текущие версии на ноде
	xrayCur := ""
	if out, err := a.SSH(host, "/usr/local/bin/xray version 2>/dev/null | head -1 | awk '{print $2}'"); err == nil {
		xrayCur = strings.TrimSpace(out)
	}
	agentCur := ""
	if out, err := a.SSH(host, "curl -s --max-time 5 -H 'X-Agent-Token: "+a.AgentToken(id)+"' http://127.0.0.1:9101/info"); err == nil {
		var info map[string]any
		if httpx.UnmarshalLogged([]byte(strings.TrimSpace(out)), &info) == nil {
			agentCur, _ = info["agent"].(string)
		}
	}
	// nginx версия на ноде
	nginxCur := ""
	if out, err := a.SSH(host, "nginx -v 2>&1 | sed 's|.*/||'"); err == nil {
		nginxCur = strings.TrimSpace(out)
	}
	// доступные версии xray: стабильные + бета отдельно
	var xrayFull []Release
	if a.Releases != nil {
		xrayFull = a.Releases("XTLS/Xray-core", 12)
	}
	var xrayAvail, xrayBeta []string
	for _, r := range xrayFull {
		if r.Prerelease {
			xrayBeta = append(xrayBeta, r.Tag)
		} else {
			xrayAvail = append(xrayAvail, r.Tag)
		}
	}
	if len(xrayAvail) > 8 {
		xrayAvail = xrayAvail[:8]
	}
	if len(xrayBeta) > 4 {
		xrayBeta = xrayBeta[:4]
	}
	// агент: версия на мастере (эталон) + доступные релизы
	agentMaster := ""
	if out, err := exec.Command("/usr/local/bin/xkit-agent", "--version").Output(); err == nil {
		agentMaster = strings.TrimSpace(string(out))
	}
	httpx.WriteJSON(w, map[string]any{
		"id":           id,
		"xray_current": xrayCur, "xray_available": xrayAvail, "xray_beta": xrayBeta,
		"agent_current": agentCur, "agent_master": agentMaster,
		"agent_update_available": agentMaster != "" && agentCur != agentMaster,
		"nginx_current":          nginxCur,
	})
}

func (a *API) Update(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID        string `json:"id"`
		Component string `json:"component"`
		Version   string `json:"version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ID == "" || req.Component == "" {
		http.Error(w, "id и component обязательны", 400)
		return
	}
	var host string
	if err := a.Store.DB().QueryRow(`SELECT host FROM nodes WHERE id=?`, req.ID).Scan(&host); err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	switch req.Component {
	case "xray":
		ver := req.Version
		if ver == "" {
			ver = a.XrayPinned // дефолт — парная версия (инвариант go.mod ↔ бинарь)
		}
		// SEC-02: версия строго X.Y.Z (анти-command-injection в SSH-скрипте ноды).
		if a.ValidVersion == nil || !a.ValidVersion(ver) {
			http.Error(w, "version: формат X.Y.Z", 400)
			return
		}
		script, err := xrayupdate.Script(ver)
		if err != nil {
			http.Error(w, "version: "+err.Error(), http.StatusBadRequest)
			return
		}
		out, err := a.SSH(host, script)
		if err != nil {
			http.Error(w, "обновление xray: "+out, 500)
			return
		}
		a.Store.AddEvent("node_update", "ok", fmt.Sprintf("нода %s: xray → %s", req.ID, strings.TrimSpace(out)), fmt.Sprintf(`{"node":%q}`, req.ID))
		httpx.WriteJSON(w, map[string]any{"ok": true, "component": "xray", "version": strings.TrimSpace(out)})
	case "agent":
		if err := a.InstallAgent(req.ID, host); err != nil {
			http.Error(w, "обновление агента: "+err.Error(), 500)
			return
		}
		a.Store.AddEvent("node_update", "ok", "нода "+req.ID+": агент обновлён", fmt.Sprintf(`{"node":%q}`, req.ID))
		httpx.WriteJSON(w, map[string]any{"ok": true, "component": "agent"})
	case "nginx":
		script := `set -e
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq nginx >/dev/null 2>&1
nginx -t 2>&1
systemctl reload nginx
nginx -v 2>&1 | sed 's|.*/||'`
		out, err := a.SSH(host, script)
		if err != nil {
			http.Error(w, "обновление nginx: "+out, 500)
			return
		}
		a.Store.AddEvent("node_update", "ok", fmt.Sprintf("нода %s: nginx → %s", req.ID, strings.TrimSpace(out)), fmt.Sprintf(`{"node":%q}`, req.ID))
		httpx.WriteJSON(w, map[string]any{"ok": true, "component": "nginx", "version": strings.TrimSpace(out)})
	default:
		http.Error(w, "component: xray|agent|nginx", 400)
	}
}

func (a *API) diagnosticTarget(ctx context.Context, id string) (camoTarget, sql.NullInt64, error) {
	n := camoTarget{id: id}
	var awg sql.NullInt64
	err := a.Store.DB().QueryRowContext(ctx, `SELECT host,port,ssh_port,tunnel,tunnel_cfg,
 (SELECT port FROM awg_cascades WHERE node_id=nodes.id AND enabled=1) FROM nodes WHERE id=?`, id).Scan(&n.host, &n.port, &n.ssh, &n.transport, &n.config, &awg)
	return n, awg, err
}

// CheckAccess uses the same SSH and HTTPS probes as the full node check.
func (a *API) CheckAccess(parent context.Context, want store.Node) (SSHState, time.Duration, bool, error) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	n, awg, err := a.diagnosticTarget(ctx, want.ID)
	changed := fmt.Errorf("параметры ноды изменились")
	if err != nil || n.host != want.Host || n.ssh != want.SSHPort || n.transport != want.Tunnel || n.port != want.Port || n.config != want.TunnelCfg || a.CheckRoute == nil {
		return SSHState{}, 0, false, changed
	}
	target := n.ufwNode()
	if awg.Valid {
		target.Tunnel, target.Port = "awg", int(awg.Int64)
	}
	started := time.Now()
	ip, _, status := n.diagnosticSSH(ctx, target.Tunnel, target.Port, true, false, net.DefaultResolver.LookupNetIP)
	ssh := a.SSHHistory.record(sshEndpoint{n.id, n.host, n.ssh}, started, status)
	address := ""
	if ip.IsValid() {
		address = ip.String()
	}
	d, ok := a.CheckRoute(ctx, target, address)
	if current, port, e := a.diagnosticTarget(ctx, n.id); e != nil || current != n || port != awg {
		return SSHState{}, 0, false, changed
	}
	return ssh, d, ok, nil
}

// Check shares the server snapshot with the legacy POST /nodes/test-tunnel.
func (a *API) Check(w http.ResponseWriter, r *http.Request) {
	a.checkNode(w, r, net.DefaultResolver.LookupNetIP)
}

func (a *API) checkNode(w http.ResponseWriter, r *http.Request, resolve camoResolver) {
	tunnelOnly := r.Method == http.MethodPost
	id := r.URL.Query().Get("id")
	if tunnelOnly {
		var req struct {
			ID string `json:"id"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.ID == "" {
			http.Error(w, "id required", 400)
			return
		}
		id = req.ID
	} else if id == "" {
		http.Error(w, "id обязателен", 400)
		return
	}
	readTarget := func() (camoTarget, sql.NullInt64, error) { return a.diagnosticTarget(r.Context(), id) }
	n, awgPort, err := readTarget()
	if err != nil {
		http.Error(w, "нода не найдена", 404)
		return
	}
	full := !tunnelOnly && r.URL.Query().Get("full") == "1"
	tr, port := n.transport, n.port
	if awgPort.Valid {
		tr, port = "awg", int(awgPort.Int64)
	}
	if tunnelOnly && port == 0 && !usesUDP(tr) {
		port = 443
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	started := time.Now()
	ip, report, outcome := n.diagnosticSSH(ctx, tr, port, tunnelOnly, full, resolve)
	ssh := a.SSHHistory.record(sshEndpoint{n.id, n.host, n.ssh}, started, outcome)
	has := func(key string) bool { return strings.Contains(report, "\n"+key+"\n") }
	site := !tunnelOnly && camoDomainOK(n.host) && (has("site") || inheritSite(&tunnel.Params{Host: n.host}, n.config))
	var checks []map[string]any
	passed := 0
	add := func(name, legacy string, ok bool, detail string) {
		if ok {
			passed++
		}
		if detail == "" {
			detail = "не подтверждено"
			if ok {
				detail = "OK"
			}
		}
		if tunnelOnly {
			checks = append(checks, map[string]any{"name": legacy, "ok": ok, "msg": detail})
		} else {
			checks = append(checks, map[string]any{"name": name, "ok": ok, "detail": detail})
		}
	}
	add("SSH доступ", "ssh", outcome == "available", "")
	if outcome == "available" && report == "" {
		add("Диагностика ноды", "diagnostics", false, "Не удалось получить результаты проверки")
	}
	if report != "" {
		add("Xray сервис", "xray", has("xray"), "")
		proto := "TCP"
		if usesUDP(tr) {
			proto = "UDP"
		}
		add(fmt.Sprintf("Порт туннеля %d/%s", port, proto), "port", has("port"), "")
	}
	if report != "" && !tunnelOnly {
		add("Конфиг Xray валиден", "", has("config"), "")
		if site {
			add("nginx camo", "", has("nginx"), "")
		}
		ufw := ""
		if has("ufw=Status: inactive") {
			ufw = "Status: inactive"
		} else if has("ufw=Status: active") {
			ufw = "Status: active"
		}
		add("UFW активен", "", ufw == "Status: active", ufw)
		add("Агент ноды", "", has("agent"), "")
		if needsNodeCert(tr) {
			detail := "файл для SNI не найден"
			if has("cert") {
				detail = "файл для SNI найден"
			}
			add("TLS сертификат", "", has("cert"), detail)
		}
		_, line, _ := strings.Cut(report, "\ndisk=")
		pct, _, _ := strings.Cut(line, "\n")
		disk, err := strconv.ParseUint(pct, 10, 8)
		detail := ""
		if err == nil {
			detail = fmt.Sprintf("%d%%", disk)
		}
		add("Диск < 90%", "", err == nil && disk < 90, detail)
		add("NTP синхронизирован", "", has("ntp"), "")
	}
	if full && site {
		_, line, _ := strings.Cut(report, "\nCAMO_READY ")
		digest, _, _ := strings.Cut(line, "\n")
		ok := false
		detail := "не проверено: локальный сайт ноды не подтверждён"
		if ip.IsValid() && len(digest) == 64 {
			probe, stop := context.WithTimeout(ctx, 5*time.Second)
			err := verifyCamoHTTPS(probe, strings.ToLower(n.host), net.JoinHostPort(ip.String(), "443"), digest, nil)
			stop()
			ok = err == nil
			detail = "сертификат и содержимое CAMO проверены"
			if err != nil {
				detail = err.Error()
			}
		}
		add("HTTPS CAMO", "", ok, detail)
	}
	if !full && !usesUDP(tr) {
		ok, lat := ProbeNodePub(n.host, port, 5)
		detail := "тест TLS не прошёл"
		if ok {
			detail = fmt.Sprintf("TLS: %.0f мс", lat)
		}
		add("Туннель отвечает (проба)", "tunnel", ok, detail)
	} else {
		detail := "не проверен: передача данных через ноду не подтверждена"
		ok := false
		if a.CheckRoute != nil && port > 0 && port <= 65535 {
			target := n.ufwNode()
			target.Tunnel, target.Port = tr, port
			var elapsed time.Duration
			address := ""
			if ip.IsValid() {
				address = ip.String()
			}
			elapsed, ok = a.CheckRoute(ctx, target, address)
			if ok {
				detail = fmt.Sprintf("HTTPS через туннель: %d мс", elapsed.Milliseconds())
			}
		}
		add("Туннель", "tunnel", ok, detail)
	}
	healthy := passed == len(checks)
	if tunnelOnly {
		level := "warn"
		if healthy {
			level = "ok"
		}
		a.Store.AddEvent("tunnel_test", level, fmt.Sprintf("тест туннеля %s: %v", id, healthy), "{}")
		httpx.WriteJSON(w, map[string]any{"ok": healthy, "node": id, "checks": checks})
		return
	}
	result := map[string]any{"id": id, "checks": checks, "passed": passed, "total": len(checks), "healthy": healthy}
	if full {
		// Do not return old SSH or VPN results for a changed node identity.
		if current, awg, e := readTarget(); e != nil || current != n || awg != awgPort {
			http.Error(w, "Параметры ноды изменились. Повторите проверку.", http.StatusConflict)
			return
		}
		result["full"] = true
		result["ssh_status"] = ssh.Status
		if ssh.CheckedAt > 0 {
			result["ssh_checked_at"] = ssh.CheckedAt
		}
	}
	httpx.WriteJSON(w, result)
}

func needsNodeCert(tr string) bool {
	switch tr {
	case "ws", "ws-tls", "grpc", "grpc-tls", "hy2", "hysteria2":
		return true
	}
	return false
}

// One strict SSH session per address until the diagnostic command succeeds.
func (n camoTarget) diagnosticSSH(parent context.Context, tr string, port int, tunnelOnly, full bool, resolve camoResolver) (netip.Addr, string, string) {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	if n.ssh < 1 || n.ssh > 65535 || (!camoDomainOK(n.host) && net.ParseIP(n.host) == nil) {
		return netip.Addr{}, "", "unknown"
	}
	flag := "-t"
	if usesUDP(tr) {
		flag = "-u"
	}
	remote := fmt.Sprintf(`export LC_ALL=C
systemctl is-active --quiet xray && echo xray
ss -Hln %s 'sport = :%d' | grep -q . && echo port
`, flag, port)
	if !tunnelOnly {
		remote += `/usr/local/bin/xray run -test -config /usr/local/etc/xray/config.json >/dev/null 2>&1 && echo config
status=$(ufw status) && printf 'ufw=%s\n' "$(printf '%s\n' "$status" | head -1)"
systemctl is-active --quiet xkit-agent && echo agent
df -P / | awk 'NR==2 {sub(/%$/, "", $5); print "disk=" $5}'
[ "$(timedatectl show -p NTPSynchronized --value)" = yes ] && echo ntp
`
		if needsNodeCert(tr) {
			var cfg struct{ SNI string }
			_ = json.Unmarshal([]byte(n.config), &cfg)
			if cfg.SNI == "" {
				cfg.SNI = n.host
			}
			if camoDomainOK(cfg.SNI) || net.ParseIP(cfg.SNI) != nil {
				remote += "test -s " + ShellQuote("/etc/letsencrypt/live/"+cfg.SNI+"/fullchain.pem") + " && echo cert\n"
			}
		}
	}
	if !tunnelOnly && camoDomainOK(n.host) {
		// Older published sites may predate the siteManaged flag.
		remote += `systemctl is-active --quiet nginx && echo nginx
if [ -e /etc/nginx/conf.d/xkit-node-camo.conf ]; then
 echo site
`
		if full && n.eligible() == nil {
			remote += "python3 -I -c " + ShellQuote(camoWebProgram) + " " + ShellQuote(strings.ToLower(n.host)) + " check"
			if n.sharedSite() {
				remote += " local-tls"
			}
			remote += "\n"
		}
		remote += "fi\n"
	}
	status := "unknown"
	ips, _ := resolve(ctx, "ip", n.host)
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() && !ip.IsLoopback() {
			continue
		}
		cmd := n.command(ctx, ip, remote+"exit 0")
		var out securityOutput
		cmd.Stdout = &out
		err := cmd.Run()
		// A failed remote command proves login, but its report may be incomplete.
		if status != "available" {
			status = sshOutcome(ctx, err)
		}
		if err == nil {
			return ip, "\n" + out.data.String() + "\n", status
		}
	}
	return netip.Addr{}, "", status
}

// ProbeNodePub checks only a TLS handshake, not authenticated tunnel traffic.
func ProbeNodePub(host string, port, timeoutSec int) (bool, float64) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: time.Duration(timeoutSec) * time.Second}
	start := time.Now()
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: host, MinVersion: tls.VersionTLS12})
	if err != nil {
		return false, 0
	}
	conn.Close()
	return true, float64(time.Since(start).Microseconds()) / 1000
}
