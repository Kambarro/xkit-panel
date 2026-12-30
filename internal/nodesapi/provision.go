package nodesapi

// provision.go — добавление ноды и её SSH-установка (шаг 2.7, шаг C2): бинарь
// Xray, systemd, REALITY-ключи, каскадный туннель, TLS, UFW, fail2ban, агент,
// AWG/camo. Прогресс установки и вспомогательные действия приходят из api.

import (
	"context"
	"encoding/base64"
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
	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
	"github.com/kambarro/xkit-panel/internal/util"
	"golang.org/x/crypto/ssh"
)

// AddNode — POST /api/nodes: создать ноду и запустить SSH-установку в фоне.
func (a *API) AddNode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name       string  `json:"name"`
		Country    string  `json:"country"`
		Host       string  `json:"host"`
		Port       int     `json:"port"`
		Priority   int     `json:"priority"` // дефолт 0 (балансир сам), не спрашивается в форме
		Price      float64 `json:"price"`    // дефолт 0 (балансир сам), не спрашивается в форме
		SSHUser    string  `json:"ssh_user"`
		SSHPass    string  `json:"ssh_pass"` // основной способ для не-технарей
		SSHKey     string  `json:"ssh_key"`  // опция для продвинутых (путь к ключу на мастере)
		Tunnel     string  `json:"tunnel"`
		PathMode   string  `json:"path_mode"`
		ExpiryDays int     `json:"expiry_days"` // дней от сегодня, 0 = бессрочно
		ExpiryDate string  `json:"expiry_date"` // YYYY-MM-DD, приоритет над expiry_days
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	// УРОК XKIT (валидация на границе доверия + input_clean): trim + проверка.
	body.Host = strings.TrimSpace(body.Host)
	body.Country = strings.TrimSpace(body.Country)
	body.Name = strings.TrimSpace(body.Name)
	// SEC-13: валидация имени (без кавычек/угловых скобок — XSS в onclick)
	if strings.ContainsAny(body.Name, invalidNodeNameChars) {
		http.Error(w, "имя ноды содержит недопустимые символы", 400)
		return
	}
	if body.Host == "" || body.Country == "" {
		http.Error(w, "host and country required", 400)
		return
	}
	host, sshPort, err := ParseHostSSHPort(body.Host)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	body.Host = host
	switch body.PathMode {
	case "":
		body.PathMode = "legacy"
	case "legacy", "auto", "optimal", "ipv4", "ipv6":
	default:
		http.Error(w, "неизвестный path_mode", 400)
		return
	}
	if body.Port < 0 || body.Port > 65535 {
		http.Error(w, "port 1..65535", 400)
		return
	}
	if strings.EqualFold(strings.TrimSpace(body.Tunnel), "awg") {
		http.Error(w, "AWG подключается отдельно после установки агента ноды", 400)
		return
	}
	// нужен либо пароль, либо ключ (для не-технарей — пароль)
	if body.SSHPass == "" && body.SSHKey == "" {
		http.Error(w, "ssh_pass required (пароль root от сервера ноды)", 400)
		return
	}
	// имя по умолчанию = страна+host (чтобы не спрашивать лишнее поле)
	if body.Name == "" {
		body.Name = fmt.Sprintf("%s (%s)", body.Country, body.Host)
	}
	if net.ParseIP(host) == nil && !camoDomainOK(host) {
		http.Error(w, "укажите IP или полное доменное имя ноды", 400)
		return
	}
	body.Port = newNodePort(host, sshPort, body.Port, body.Tunnel)
	if body.Port == 0 {
		http.Error(w, "конфликт портов: SSH, туннель и веб-сервер (80/443) должны использовать разные порты", 400)
		return
	}
	// price/priority дефолт 0 — балансировщик сам по тестам/нагрузке (не форма)
	if body.Tunnel == "" {
		body.Tunnel = "reality"
	}
	if body.SSHUser != "" && body.SSHUser != "root" {
		http.Error(w, "для установки и управления нодой требуется SSH-доступ root", 400)
		return
	}

	// country_code: СТАБИЛЬНЫЙ из country_codes (урок QA: не выводить из нод —
	// иначе переустановка ноды меняет код и ломает старые UUID клиентов).
	code, err := a.Store.CountryCode(body.Country)
	if err != nil || code == 0 {
		http.Error(w, "не удалось выдать код страны", 500)
		return
	}

	nodeID, err := GenerateUniqueNodeID(a.Store, strings.ToLower(body.Country))
	if err != nil {
		http.Error(w, "не удалось выдать уникальный ID ноды: "+err.Error(), 500)
		return
	}

	// Одной удачной TCP-пробы достаточно для alive: до outbound исключаем и пробы, и назначения.
	expiry, err := NodeExpiry(body.ExpiryDate, body.ExpiryDays)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	n := store.Node{ID: nodeID, Name: body.Name, Country: body.Country, CountryCode: code,
		Priority: body.Priority, Price: body.Price, Host: body.Host, Port: body.Port, SSHPort: sshPort,
		Tunnel: body.Tunnel, Health: "provisioning", Expiry: expiry, Enabled: false}
	// A second ID for this host would invalidate the first node's DNS proof.
	// Check in the INSERT, not before it; never replace a concurrent install.
	result, err := a.Store.DB().ExecContext(r.Context(), `INSERT INTO nodes
		(id,name,country,country_code,priority,price,host,port,ssh_port,tunnel,tunnel_cfg,health,expiry,enabled,capacity,note)
		SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE NOT EXISTS (
			SELECT 1 FROM nodes WHERE lower(host)=lower(?) AND NOT `+store.NodeDNSWritableSQL+`)`,
		n.ID, n.Name, n.Country, n.CountryCode, n.Priority, n.Price, n.Host, n.Port, n.SSHPort, n.Tunnel, n.TunnelCfg, n.Health, n.Expiry, n.Enabled, n.Capacity, n.Note, n.Host)
	if err != nil {
		http.Error(w, "save node: "+err.Error(), 500)
		return
	}
	if count, err := result.RowsAffected(); err != nil || count != 1 {
		http.Error(w, ErrDNSUnconfirmed.Error(), http.StatusConflict)
		return
	}
	// SSH-оркестрация установки ноды (асинхронно, статус в events)
	go a.provisionNode(nodeID, body.Host, sshPort, body.Port, body.Tunnel, body.SSHUser, body.SSHPass, body.SSHKey, body.Name, body.PathMode)
	a.Store.AddEvent("node_add", "info", fmt.Sprintf("нода %s (%s) добавляется: %s", body.Name, body.Country, body.Host), fmt.Sprintf(`{"node":%q}`, nodeID))
	httpx.WriteJSON(w, map[string]any{"node": n, "status": "provisioning"})
}

// ProvisionNode — повторная SSH-установка Xray на ноде (бинарь+конфиг+systemd+nginx camo).
func (a *API) ProvisionNode(nodeID, name, country, host string, sshPort, port int, tunnelType, sshUser, sshPass, sshKey string, code uint32) bool {
	// Retunnel: не применять выбор пути или сетевую подготовку новой ноды.
	return a.provisionNode(nodeID, host, sshPort, port, tunnelType, sshUser, sshPass, sshKey, name, "")
}

func (a *API) provisionNode(nodeID, host string, sshPort, port int, tunnelType, sshUser, sshPass, sshKey, name, pathMode string) (installed bool) {
	a.provisionStep(nodeID, 0, "Подготовка")
	logEvent := func(sev, msg string) {
		if sev == "error" && pathMode != "" {
			if _, err := a.Store.DB().Exec(`UPDATE nodes SET enabled=0,health='down',health_fails=3 WHERE id=? AND (health='provisioning' OR tunnel_cfg='')`, nodeID); err != nil {
				msg += "; не удалось записать отказ установки: " + err.Error()
			}
		}
		a.Store.AddEvent("node_provision", sev, fmt.Sprintf("%s: %s", name, msg), fmt.Sprintf(`{"node":%q}`, nodeID))
		if sev == "error" {
			a.provisionError(nodeID, msg)
		}
	}
	step := func(number int, title string) {
		a.provisionStep(nodeID, number, title)
		logEvent("info", fmt.Sprintf("%d/%d %s", number, a.TotalSteps, title))
	}
	// SSH команда helper
	checking := "accept-new"
	var existing bool
	if pathMode == "" {
		// The legacy SSH installer rebuilds the entire config. Only the
		// transactional ApplyTransport path may change a managed site.
		unlock, err := a.LockNodeEdit(nodeID)
		if err != nil {
			logEvent("error", err.Error())
			return false
		}
		defer unlock()
		var cfg string
		var site struct {
			SiteName    string
			SiteManaged bool
		}
		err = a.Store.DB().QueryRow(`SELECT tunnel_cfg FROM nodes AS n
			WHERE id=? AND host=? AND ssh_port=? AND port=?
			AND (SELECT count(*) FROM nodes WHERE lower(host)=lower(n.host))=1`, nodeID, host, sshPort, port).Scan(&cfg)
		if err != nil || (cfg != "" && json.Unmarshal([]byte(cfg), &site) != nil) || site.SiteName != "" || site.SiteManaged {
			logEvent("error", "Повторная установка недоступна: проверьте ноду и используйте смену транспорта без переустановки")
			return false
		}
		existing = cfg != ""
		checking = "yes"
	}
	connectionArgs := func(flag string) []string {
		args := []string{flag, strconv.Itoa(sshPort), "-o", "StrictHostKeyChecking=" + checking, "-o", "UserKnownHostsFile=" + panelHosts, "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=15", "-o", "UpdateHostKeys=no", "-o", "GlobalKnownHostsFile=none"}
		// Даже при отсутствующем -i не пробовать ~/.ssh/id_* или агент.
		args = append(args, "-F", "/dev/null", "-o", "ControlPath=none", "-o", "IdentityFile=none", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none")
		if sshKey != "" {
			args = append(args, "-o", "PreferredAuthentications=publickey", "-o", "BatchMode=yes", "-i", sshKey)
		} else {
			args = append(args, "-o", "PubkeyAuthentication=no")
		}
		return args
	}
	sshCmd := func(remote string) (string, error) {
		args := connectionArgs("-p")
		args = append(args, fmt.Sprintf("%s@%s", sshUser, host), remote)
		var cmd *exec.Cmd
		if sshPass != "" && sshKey == "" {
			cmd = exec.Command("sshpass", append([]string{"-e", "ssh"}, args...)...)
			cmd.Env = append(os.Environ(), "SSHPASS="+sshPass)
		} else {
			cmd = exec.Command("ssh", args...)
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	scpCmd := func(local, remote string) error {
		args := connectionArgs("-P")
		args = append(args, local, scpTarget(sshUser, host, remote))
		var cmd *exec.Cmd
		if sshPass != "" && sshKey == "" {
			cmd = exec.Command("sshpass", append([]string{"-e", "scp"}, args...)...)
			cmd.Env = append(os.Environ(), "SSHPASS="+sshPass)
		} else {
			cmd = exec.Command("scp", args...)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %s", err, out)
		}
		return nil
	}

	step(1, "SSH подключение")
	explicitRoot := sshUser == "root"
	if pathMode != "" && sshUser == "" {
		sshUser = "root"
	}
	if pathMode != "" && sshUser != "root" {
		logEvent("error", "для управления нодой требуется SSH-доступ root")
		return false
	}
	logEvent("info", "SSH подключение…")
	if out, err := sshCmd("echo OK; hostname"); err != nil {
		logEvent("error", "SSH failed: "+out)
		return
	}
	checking = "yes"
	// A repair may replace the whole file. Check ownership before the first
	// write and pin the same receipt for generation, not a mutable template.
	servers, err := a.Store.EffectiveExitDNS(nodeID)
	if err != nil || (!existing && len(servers) > 0) {
		logEvent("error", "не подтверждены настройки DNS ноды")
		return false
	}
	var previous string
	if existing {
		previous, err = sshCmd(`cat /usr/local/etc/xray/config.json`)
		if err == nil {
			servers, err = a.NodeExitDNS(nodeID, host, previous)
		}
		if err != nil {
			logEvent("error", "не подтверждены конфигурация Xray и DNS ноды")
			return false
		}
	}
	// До записи ключей, hardening и остановки действующего Xray.
	if _, err := sshCmd(`command -v ss >/dev/null && command -v ip >/dev/null && ss -Hln >/dev/null || exit 1
if command -v ufw >/dev/null || [ -x /usr/sbin/ufw ]; then python3 -I -c 'import ipaddress'; fi`); err != nil {
		logEvent("error", "Проверьте iproute2 (ss и ip) и Python 3 для UFW на ноде")
		return
	}
	raw, err := sshCmd(nodeInventory)
	if err != nil {
		logEvent("error", "Не удалось получить адреса ноды через iproute2")
		return
	}
	paths := installationPaths(raw, host, routeSource)
	tr := tunnel.TCPReality
	switch tunnelType {
	case "xhttp", "xhttp-reality":
		tr = tunnel.XHTTPReality
	case "ws", "ws-tls":
		tr = tunnel.WSTLS
	case "grpc", "grpc-tls":
		tr = tunnel.GRPCTLS
	case "hysteria2", "hy2":
		tr = tunnel.Hysteria2
	}
	ensureAccess := func() bool {
		if script := installationAccess(raw, paths, port, tr); script != "" {
			if _, err := sshCmd(script); err == nil {
				return true
			}
		}
		logEvent("error", fmt.Sprintf("Не подтверждён доступ мастера к %d/%s. Проверьте адреса и правила UFW", port, tr.PortProtocol()))
		return false
	}
	if pathMode == "" {
		var old string
		if err := a.Store.DB().QueryRow(`SELECT tunnel FROM nodes WHERE id=?`, nodeID).Scan(&old); err != nil {
			logEvent("error", "Не удалось проверить транспорт ноды")
			return false
		}
		oldTCP := port
		if old == "hy2" || old == "hysteria2" || old == "awg" {
			oldTCP = 0
		}
		if err := a.protectWebPorts(nodeID, host, oldTCP, port, tr); err != nil {
			logEvent("error", err.Error())
			return false
		}
		// Retunnel: отказ должен сохранить рабочий конфиг и сервис.
		if !ensureAccess() {
			return
		}
	} else {
		sev, summary := paths.DoctorSummary()
		logEvent(sev, summary)
	}
	if pathMode != "" {
		keyPath := nodeSSHKey()
		confirmed := func() bool {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			out, err := nodeCommand(ctx, host, sshPort, "", `test "$(id -u)" = 0 && echo OK`).Output()
			return err == nil && strings.TrimSpace(string(out)) == "OK"
		}
		// Не переписывать уже работающий доступ панели при входе с пользовательским ключом.
		if sshKey == "" || !confirmed() {
			if sshKey != "" && !explicitRoot {
				logEvent("error", "Для установки ключа панели укажите ssh_user=root явно")
				return false
			}
			masterIP, _ := installationPeers(raw)
			if masterIP == "" || (sshKey == "" && sshPass == "") {
				logEvent("error", "Не подтверждён источник SSH для установки ключа панели")
				return false
			}
			if _, err := os.Stat(keyPath); os.IsNotExist(err) {
				if out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-f", keyPath, "-N", "", "-C", "xkit-panel").CombinedOutput(); err != nil {
					logEvent("error", "ssh-keygen не сработал: "+strings.TrimSpace(string(out)))
					return false
				}
			}
			pub, err := os.ReadFile(keyPath + ".pub")
			if err != nil {
				logEvent("error", "не удалось прочитать открытый SSH-ключ панели")
				return false
			}
			key, _, options, rest, err := ssh.ParseAuthorizedKey(pub)
			if err != nil || len(options) != 0 || len(rest) != 0 {
				logEvent("error", "некорректный открытый SSH-ключ панели")
				return false
			}
			if _, err := sshCmd(InstallRestrictedKeyScript(masterIP, string(ssh.MarshalAuthorizedKey(key)))); err != nil {
				logEvent("error", "SSH-ключ панели не установлен")
				return false
			}
			if !confirmed() {
				logEvent("error", "Не подтверждён вход root по SSH-ключу панели")
				return false
			}
		}
		sshKey, sshPass = keyPath, ""
	}
	// === SECURITY HARDENING ноды (MPTCP/DSA + смена SSH-порта) ===
	if out, err := sshCmd(HardenNodeScript()); err != nil || !strings.Contains(out, "HARDEN_OK") {
		logEvent("warn", "hardening ноды (MPTCP/DSA): "+out)
	}
	if shouldMoveSSH(pathMode, sshPort, sshKey) {
		// The supervisor checks listeners atomically with respect to other XKIT moves.
		next := GenSSHPort(func(p int) bool { return p == port })
		sshPort, err = moveNodeSSH(a.Store.DB(), nodeID, sshUser, host, sshKey, raw, next, panelHosts, 12*time.Second)
		if sshPort == 0 {
			logEvent("error", fmt.Sprintf("Смена SSH-порта: %v; установка остановлена", err))
			return false
		}
		if err != nil {
			logEvent("warn", fmt.Sprintf("Смена SSH-порта: %v; продолжаю на %d", err, sshPort))
		} else {
			logEvent("ok", fmt.Sprintf("SSH-порт ноды: %d", sshPort))
		}
	} else if pathMode != "" && sshPort == 22 {
		logEvent("warn", "Без ключа SSH-порт оставлен на 22")
	}
	// копируем xray бинарь (с мастера /usr/local/bin/xray).
	// УРОК (QA): scp прямо в /usr/local/bin/xray → "text file busy" если xray запущен
	// (переустановка ноды). Копируем во временный файл, затем install (атомарная замена).
	// Prepare HTTPS independently before installing a new tunnel. No publication
	// or SSH migration on retunnel, including older nodes that still use 22.
	var checkSite func() error
	if pathMode != "" && camoDomainOK(host) {
		step(2, "Сайт ноды и HTTPS")
		checkSite, err = a.publishInitialSite(camoTarget{id: nodeID, host: host, name: name, ssh: sshPort, port: port, transport: tunnelType})
		if err != nil {
			logEvent("error", "Установка остановлена до изменения Xray: "+err.Error())
			return false
		}
		logEvent("ok", "CAMO опубликован и проверен с мастера по HTTPS")
	} else if pathMode != "" {
		logEvent("warn", "Нода добавлена по IP: для сайта CAMO нужен домен. Публикация HTTPS не выполнялась")
	}
	step(2, "Установка Xray")
	logEvent("info", "копирую Xray…")
	if err := scpCmd("/usr/local/bin/xray", "/tmp/xray-new"); err != nil {
		logEvent("error", "scp xray: "+err.Error())
		return
	}
	if out, err := sshCmd("systemctl stop xray 2>/dev/null; install -m755 /tmp/xray-new /usr/local/bin/xray && rm -f /tmp/xray-new && echo installed"); err != nil || !strings.Contains(out, "installed") {
		logEvent("error", "install xray: "+out)
		return
	}
	// генерим REALITY ключи ноды
	out, err := sshCmd("/usr/local/bin/xray x25519 2>/dev/null | head -2")
	if err != nil {
		logEvent("error", "x25519: "+err.Error())
		return
	}
	priv, pub := ParseX25519(out)
	sid := fmt.Sprintf("%08x", time.Now().UnixNano()%0xffffffff)
	// tunnel uuid (общий для каскада). SEC-03: никакого хардкода — берём из settings
	// (заполняется при старте из tunnel.env), при пустом значении генерим crypto/rand.
	tunnelUUID := a.Store.GetSetting("tunnel_uuid", "")
	if tunnelUUID == "" {
		tunnelUUID = a.newUUID()
		a.Store.SetSetting("tunnel_uuid", tunnelUUID)
	}

	step(3, "Туннель и TLS")
	tp := tunnel.Params{Transport: tr, Host: host, ExplicitFamily: true, Port: port, UUID: tunnelUUID,
		PublicKey: pub, PrivateKey: priv, ShortID: sid, SNI: host, MTU: a.Store.NodeMTU(nodeID)}
	// Phase one publishes HTTPS separately; it never changes REALITY for a new node.
	// Для TLS-транспортов
	// serverName должен совпадать с camo-cert: при host=IP читаем домен из nginx cert.
	if net.ParseIP(host) != nil && tr != tunnel.TCPReality && tr != tunnel.XHTTPReality {
		// grep -R (следует по symlink sites-enabled), читаем домен из letsencrypt cert пути
		certDomain, _ := sshCmd(`grep -Rh 'ssl_certificate ' /etc/nginx/sites-enabled/ /etc/nginx/conf.d/ 2>/dev/null | grep letsencrypt | head -1 | sed 's|.*/live/||;s|/.*||'`)
		certDomain = strings.TrimSpace(certDomain)
		if certDomain != "" {
			tp.SNI = certDomain
			logEvent("info", "TLS SNI = "+certDomain+" (домен camo-cert, host=IP)")
		}
	}
	if tr == tunnel.WSTLS || tr == tunnel.GRPCTLS || tr == tunnel.Hysteria2 {
		tp.TLSCert = "/etc/letsencrypt/live/" + tp.SNI + "/fullchain.pem"
		tp.TLSKey = "/etc/letsencrypt/live/" + tp.SNI + "/privkey.pem"
		if err := EnsureTLSCert(tp.SNI, sshCmd); err != nil {
			logEvent("error", err.Error())
			return
		}
		logEvent("ok", "TLS-сертификат ноды готов: "+tp.SNI)
	}
	// hysteria2: пароль + obfs (генерим)
	if tr == tunnel.Hysteria2 {
		tp.Hy2Pass = util.RandomHex(16)
		tp.Hy2Obfs = util.RandomHex(8)
	}
	step(4, "Конфигурация Xray")
	if existing {
		current, e := sshCmd(`cat /usr/local/etc/xray/config.json`)
		if e != nil || current != previous {
			logEvent("error", "конфигурация ноды изменилась во время установки")
			return false
		}
	}
	nodeCfgBytes, err := BuildNodeConfig(tp, servers)
	if err != nil {
		logEvent("error", "не удалось собрать конфигурацию Xray")
		return false
	}
	nodeCfg := string(nodeCfgBytes)

	// заливаем конфиг через SSH base64-обёрткой (SEC-04: не heredoc — SNI/path
	// внутри JSON могли разорвать heredoc-маркер и выполнить команды на ноде)
	cfgB64 := base64.StdEncoding.EncodeToString([]byte(nodeCfg))
	cfgCmd := fmt.Sprintf("mkdir -p /usr/local/etc/xray && echo '%s' | base64 -d > /usr/local/etc/xray/config.json", cfgB64)
	if out, err := sshCmd(cfgCmd); err != nil {
		logEvent("error", "config: "+out)
		return
	}
	if existing {
		current, e := sshCmd(`cat /usr/local/etc/xray/config.json`)
		if e != nil || strings.TrimSpace(current) != strings.TrimSpace(nodeCfg) {
			logEvent("error", "не подтверждена запись конфигурации Xray ноды")
			return false
		}
	}
	// systemd unit
	unit := `[Unit]
Description=Xray-core (XKIT Panel node)
After=network.target
[Service]
Type=simple
ExecStart=/usr/local/bin/xray run -config /usr/local/etc/xray/config.json
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target`
	unitCmd := fmt.Sprintf("cat > /etc/systemd/system/xray.service << 'XEOF'\n%s\nXEOF\nchmod +x /usr/local/bin/xray; systemctl daemon-reload; systemctl enable xray 2>/dev/null; systemctl restart xray", unit)
	if out, err := sshCmd(unitCmd); err != nil {
		logEvent("error", "systemd: "+out)
		return
	}
	if pathMode != "" {
		bind, err := sshCmd(workingPortCheck(tr, port))
		if err != nil {
			logEvent("error", "Xray не слушает рабочий порт ноды")
			return
		}
		if strings.TrimSpace(bind) != "dual" && paths.IPv6.State == "ready" {
			paths.IPv6 = AddressPath{State: "unavailable"}
			logEvent("warn", "Двойной сокет Xray не подтверждён; продолжаю без изменения IPv6 в UFW")
		}
		if !ensureAccess() {
			return
		}
	}
	// сохраняем tunnel_cfg (pub/sid/transport для мастера outbound)
	tunnelCfgMap := map[string]any{"publicKey": pub, "privateKey": priv, "shortId": sid, "sni": tp.SNI, "uuid": tunnelUUID, "transport": string(tr)}
	if checkSite != nil {
		tunnelCfgMap["siteManaged"] = true
	}
	if tr == tunnel.Hysteria2 {
		tunnelCfgMap["hy2Pass"] = tp.Hy2Pass
		tunnelCfgMap["hy2Obfs"] = tp.Hy2Obfs
	}
	tunnelCfgBytes := httpx.MarshalLogged(tunnelCfgMap)
	logEvent("info", fmt.Sprintf("Настроен транспорт ноды: %s", tr))

	step(5, "Сеть и защита")
	// BBR + сетевой tuning на ноде (глобальная настройка, как на мастере).
	bbrScript := `cat > /etc/sysctl.d/99-xkit.conf << 'SYSEOF'
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.tcp_fastopen=3
net.ipv4.tcp_slow_start_after_idle=0
net.ipv4.tcp_mtu_probing=1
net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.ipv4.tcp_rmem=4096 87380 16777216
net.ipv4.tcp_wmem=4096 65536 16777216
net.ipv4.ip_forward=1
SYSEOF
sysctl --system >/dev/null 2>&1`
	if out, err := sshCmd(bbrScript); err != nil {
		logEvent("warn", "BBR sysctl: "+out)
	} else {
		logEvent("ok", "BBR + fq + buffers enabled")
	}

	// fail2ban на ноде (защита SSH от брутфорса, эскалация 5→5м→1ч→навсегда)
	if out, err := sshCmd(securityapi.F2bSetupScript(sshPort)); err != nil || !strings.Contains(out, "F2B_OK") {
		logEvent("warn", "fail2ban на ноде не настроен: "+out)
	} else {
		logEvent("info", "fail2ban ноды настроен (sshd: 5 попыток → 5м/1ч/навсегда)")
	}

	step(6, "Проверка сайта и агент")
	if checkSite != nil {
		if err := checkSite(); err != nil {
			logEvent("error", "Проверка CAMO после запуска: "+err.Error())
			return false
		}
	}

	// АГЕНТ НОДЫ (метрики изнутри): ставим автоматически если бинарь есть на мастере.
	if _, err := os.Stat(localAgentBin); err == nil {
		if err := a.InstallAgent(nodeID, host); err != nil {
			logEvent("warn", "агент не установлен: "+err.Error())
		} else {
			logEvent("info", "агент ноды установлен (метрики изнутри через SSH)")
		}
	}

	step(7, "Подключение к мастеру")
	// добавляем outbound на мастере (через пакет tunnel — тот же транспорт что нода)
	// A-23: провал outbound — НЕ success. Раньше addMasterOutbound лишь логировал
	// ошибку и возвращал void, после чего provisionSetDone безусловно ставил
	// «done» с пустым error, хотя нода не подключена к мастеру. Теперь ошибка
	// фиксирует статус как failed.
	if err := a.AddMasterOutbound(nodeID, tp); err != nil {
		logEvent("error", "master outbound: "+err.Error())
		return
	}
	// Retunnel меняет только транспорт. Первичная установка включает ноду
	// вместе с готовым конфигом, если владелец не отозвал автовключение.
	query := `UPDATE nodes SET tunnel=?, tunnel_cfg=? WHERE id=?`
	if pathMode != "" {
		query = `UPDATE nodes SET tunnel=?, tunnel_cfg=?, health='alive', health_fails=0,
			enabled=CASE WHEN health='provisioning' THEN 1 ELSE enabled END WHERE id=?`
	}
	result, err := a.Store.DB().Exec(query, string(tr), string(tunnelCfgBytes), nodeID)
	if err != nil {
		logEvent("error", "нода: tunnel_cfg не сохранён: "+err.Error())
		return false
	}
	if changed, e := result.RowsAffected(); e != nil || changed != 1 {
		logEvent("error", "нода не найдена при сохранении туннеля")
		return false
	}
	a.finishInstallation(nodeID, pathMode)
	return true
}

var pinInitialSite = camoTarget.pin
var verifyInitialSite = verifyCamoHTTPS

// Обычный nodeSite разрешает только включённые ноды. При установке допускаем
// только свою ожидающую строку и повторно проверяем тот же адрес и digest.
func (a *API) publishInitialSite(n camoTarget) (func() error, error) {
	unlock, err := lockMaintenance(n.id)
	if err != nil {
		return nil, err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 175*time.Second)
	defer cancel()
	if err := n.eligible(); err != nil {
		return nil, err
	}
	pending := func(ctx context.Context) error {
		var found int
		err := a.Store.DB().QueryRowContext(ctx, `SELECT 1 FROM nodes WHERE id=? AND host=? AND name=? AND ssh_port=? AND port=? AND tunnel=? AND enabled=0 AND health='provisioning'`,
			n.id, n.host, n.name, n.ssh, n.port, n.transport).Scan(&found)
		if err != nil {
			return fmt.Errorf("параметры устанавливаемой ноды не подтверждены: %w", err)
		}
		return nil
	}
	domain := strings.ToLower(n.host)
	data, err := a.camoArchive(ctx, domain, n.name)
	if err != nil {
		return nil, err
	}
	ip, _, err := pinInitialSite(n, ctx)
	if err != nil {
		return nil, err
	}
	if err := pending(ctx); err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(ip.String(), "443")
	var digest string
	cmd := n.command(ctx, ip, "python3 -I -c "+ShellQuote(camoWebProgram)+" "+ShellQuote(domain)+" publish-confirm")
	err = camoConfirm(ctx, cmd, data, func(probe context.Context, hash string) error {
		if err := verifyInitialSite(probe, domain, addr, hash, nil); err != nil {
			return err
		}
		digest = hash
		return pending(probe)
	})
	if err != nil {
		return nil, err
	}
	return func() error {
		probe, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		return verifyInitialSite(probe, domain, addr, digest, nil)
	}, nil
}

func (a *API) finishInstallation(id, mode string) {
	a.provisionDone(id)
	if mode != "" && mode != "legacy" && a.InstalledPath != nil {
		a.InstalledPath(id, mode)
	}
}

// addMasterOutbound — добавляет/заменяет outbound ноды в config мастера через
// ЕДИНУЮ точку (replaceMasterOutbound → tp.MasterOutbound ставит sockopt.mtu из
// store → rewriteMasterOutbound атомарно пишет → verifyConfigMTU). УРОК (баг MTU):
// ранее provision писал config shell-heredoc'ом `cat >` — не атомарно, без
// проверки, MTU мог не попасть. Теперь тот же код-путь, что и смена транспорта.
//
// A-23: возвращает ошибку записи outbound. Caller (provisionNode) обязан
// перевести ноду в failed/error при провале — прежде provisionSetDone
// безусловно ставил «done» с пустым error, хотя master outbound не установлен.

func (a *API) provisionStep(id string, step int, name string) {
	if a.ProvisionStep != nil {
		a.ProvisionStep(id, step, name)
	}
}

func (a *API) provisionError(id, msg string) {
	if a.ProvisionError != nil {
		a.ProvisionError(id, msg)
	}
}

func (a *API) provisionDone(id string) {
	if a.ProvisionDone != nil {
		a.ProvisionDone(id)
	}
}

func (a *API) newUUID() string {
	if a.NewUUID == nil {
		return util.RandomHex(16)
	}
	return a.NewUUID()
}
