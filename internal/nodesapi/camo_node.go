package nodesapi

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kambarro/xkit-panel/internal/tunnel"
)

// Older DBs receive 22 from migration 040. Never guess a port from another
// row for the same host, or silently retry 22 if the selected key fails.
type camoTarget struct {
	id, host, name, transport string
	config                    string
	ssh, port                 int
}

func (a *API) camoNode(ctx context.Context, id string) (camoTarget, error) {
	n := camoTarget{id: id}
	err := a.Store.DB().QueryRowContext(ctx, `SELECT host,name,ssh_port,port,tunnel,tunnel_cfg FROM nodes WHERE id=? AND enabled=1`, id).Scan(&n.host, &n.name, &n.ssh, &n.port, &n.transport, &n.config)
	if err != nil || n.ssh < 1 || n.ssh > 65535 || n.host == "" {
		return camoTarget{}, fmt.Errorf("не подтверждены адрес и SSH-порт включённой ноды")
	}
	return n, nil
}
func nodeHostAlias(host string, port int) string {
	alias := strings.ToLower(host)
	if port == 22 {
		return alias
	}
	// OpenSSH brackets DNS names as well as IPs for non-standard ports.
	return "[" + alias + "]:" + strconv.Itoa(port)
}
func (n camoTarget) command(ctx context.Context, ip netip.Addr, remote string) *exec.Cmd {
	c := nodeCommand(ctx, ip.String(), n.ssh, nodeHostAlias(n.host, n.ssh), remote)
	c.WaitDelay = time.Second
	return c
}

//go:embed camo_web.py
var camoWebProgram string

var camoDNSName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func camoDomainOK(host string) bool {
	return len(host) <= 249 && camoDNSName.MatchString(strings.ToLower(host))
}

func usesUDP(tr string) bool {
	return tr == "hy2" || tunnel.Transport(tr).PortProtocol() == "udp"
}

// Only a brand-new domain node gets an independent tunnel port. Existing
// sockets are never moved by an update, repair or scheduled inspection.
func newNodePort(host string, ssh, requested int, transport string) int {
	if camoDomainOK(host) {
		if ssh == 80 || ssh == 443 || ((requested == 80 || requested == 443) && !usesUDP(transport)) {
			return 0
		}
		if requested == 0 {
			requested = 8443
			if ssh == requested {
				requested = 8444
			}
		}
	}
	if requested == 0 {
		requested = 443
	}
	if requested == ssh {
		return 0
	}
	return requested
}
func (n camoTarget) eligible() error {
	if !camoDomainOK(n.host) {
		return errors.New("для HTTPS CAMO нужен домен ноды с A/AAAA, одного IP недостаточно")
	}
	if n.ssh == 443 || n.ssh == 80 {
		return errors.New("SSH занимает веб-порт: сначала подтвердите другой вход")
	}
	if n.sharedSite() {
		if n.ssh == 8443 {
			return errors.New("порт внутреннего HTTPS занят SSH")
		}
		return nil
	}
	if n.port == 443 && realityNetwork(n.transport) != "" {
		return errors.New("TCP 443 занят REALITY. В настройках ноды можно отдельно подключить сайт без переноса туннеля")
	}
	if (n.port == 80 || n.port == 443) && !usesUDP(n.transport) {
		return fmt.Errorf("порт %d закреплён за туннелем. Сначала перенесите туннель отдельной операцией; SSH не меняется", n.port)
	}
	return nil
}

// One mutation per node, shared by new API instances. Doctor is read-only.
var nodeMaintenance sync.Map

func lockMaintenance(id string) (func(), error) {
	if _, busy := nodeMaintenance.LoadOrStore(id, true); busy {
		return nil, errors.New("на ноде уже идёт операция обслуживания")
	}
	return func() { nodeMaintenance.Delete(id) }, nil
}

func (n camoTarget) pin(ctx context.Context) (netip.Addr, string, error) {
	return n.pinResolved(ctx, net.DefaultResolver.LookupNetIP, nil)
}

type camoResolver func(context.Context, string, string) ([]netip.Addr, error)

func (n camoTarget) pinResolved(ctx context.Context, resolve camoResolver, match func(netip.Addr) bool) (netip.Addr, string, error) {
	return n.pinObserved(ctx, resolve, match, nil)
}

func (n camoTarget) pinObserved(ctx context.Context, resolve camoResolver, match func(netip.Addr) bool, history *SSHHistory) (netip.Addr, string, error) {
	ips, err := resolve(ctx, "ip", n.host)
	if err != nil || len(ips) == 0 {
		return netip.Addr{}, "", errors.New("не удалось определить адрес ноды")
	}
	started := time.Now()
	endpoint := sshEndpoint{n.id, n.host, n.ssh}
	attempted, refused := false, true
	for _, ip := range ips {
		ip = ip.Unmap()
		if !ip.IsGlobalUnicast() || ip.Zone() != "" || match != nil && !match(ip) {
			continue
		}
		out, e := n.command(ctx, ip, `printf '%s\n' "$SSH_CONNECTION"`).Output()
		if _, _, ok := sshEndpoints(string(out), n.ssh); ok && e == nil {
			// SSH is established before site publication or the external HTTPS check.
			history.record(endpoint, started, "available")
			return ip, string(out), nil
		}
		attempted = true
		refused = refused && sshOutcome(ctx, e) == "unavailable"
		if match != nil || ctx.Err() != nil {
			break
		}
	}
	if attempted && refused {
		history.record(endpoint, started, "unavailable")
	}
	return netip.Addr{}, "", fmt.Errorf("вход SSH на порту %d не подтверждён: проверьте доступ и сохранённый ключ", n.ssh)
}

// Pin the connection to the authenticated node. Do not follow redirects, use
// a proxy, or accept a generic 200 (including the nginx welcome page).
func verifyCamoHTTPS(ctx context.Context, domain, addr, digest string, config *tls.Config) error {
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: config, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(ctx, "tcp", addr)
	}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+"/", nil)
	if err != nil {
		return err
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		var cert *tls.CertificateVerificationError
		var network net.Error
		switch {
		case errors.As(err, &cert):
			return camoFailure{"certificate", "HTTPS с мастера: не подтверждены имя, срок действия или цепочка сертификата"}
		case errors.As(err, &network) && network.Timeout():
			return camoFailure{"timeout", "HTTPS с мастера: истекло время ожидания ответа на TCP 443"}
		default:
			return camoFailure{"https", "HTTPS с мастера: не удалось получить ответ от ноды на TCP 443"}
		}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return camoFailure{"http_status", fmt.Sprintf("HTTPS CAMO: HTTP %d", res.StatusCode)}
	}
	h := sha256.New()
	count, err := io.Copy(h, io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return camoFailure{"https", "HTTPS с мастера: не удалось полностью прочитать страницу"}
	}
	if count == 0 || count >= 64<<20 || hex.EncodeToString(h.Sum(nil)) != digest {
		return camoFailure{"site_content", "HTTPS отдаёт не опубликованный index.html"}
	}
	return nil
}

// Keep the remote rollback scope open until the master verifies the actual
// HTTPS response. EOF before commit is a refusal, never an implicit success.
func camoConfirm(ctx context.Context, cmd *exec.Cmd, data []byte, verify func(context.Context, string) error) (err error) {
	return camoConfirmWithin(ctx, cmd, data, 10*time.Second, verify)
}

func camoConfirmWithin(ctx context.Context, cmd *exec.Cmd, data []byte, budget time.Duration, verify func(context.Context, string) error) (err error) {
	var diagnostic camoStderr
	cmd.Stderr = &diagnostic
	var decisionStarted, commitSent bool
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return err
	}
	if err = cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return err
	}
	defer func() {
		in.Close()
		if e := cmd.Wait(); e != nil {
			// Preserve our own HTTPS failure when EOF causes the node to roll back.
			reason := camoRefusal(ctx, e, diagnostic)
			var fault camoFailure
			switch {
			case errors.As(reason, &fault) && fault.code == "reality_rollback":
				err = errors.Join(reason, err)
			case !decisionStarted && reason != nil:
				err = reason
			case commitSent && reason != nil:
				err = fmt.Errorf("итог публикации не подтверждён: %w", reason)
			case err == nil:
				err = errors.New("завершение SSH не подтверждено; проверьте CAMO в Докторе")
			}
		}
	}()
	if _, err = fmt.Fprintln(in, len(data)); err != nil {
		return err
	}
	if _, err = in.Write(data); err != nil {
		return err
	}
	lines := bufio.NewScanner(out)
	if !lines.Scan() {
		return errors.New("нода не подтвердила подготовку CAMO: проверьте nginx, DNS, HTTP и сертификат")
	}
	digest, ok := strings.CutPrefix(lines.Text(), "CAMO_VERIFY ")
	if _, e := hex.DecodeString(digest); !ok || e != nil || len(digest) != 64 {
		return errors.New("некорректный ответ при подготовке сайта")
	}
	decisionStarted = true
	probe, stop := context.WithTimeout(ctx, budget)
	defer stop()
	if err = verify(probe, digest); err != nil {
		return err
	}
	if err = probe.Err(); err != nil {
		return err
	}
	if _, err = fmt.Fprintln(in, "commit"); err != nil {
		return err
	}
	commitSent = true
	if !lines.Scan() || lines.Text() != "CAMO_READY "+digest {
		return errors.New("итог публикации неизвестен; проверьте CAMO в Докторе")
	}
	return nil
}

func (a *API) nodeSite(parent context.Context, id, action string) (string, error) {
	budget := 175 * time.Second
	if action == "check" {
		budget = 10 * time.Second
	} else {
		unlock, err := a.LockNodeChange(id)
		if err != nil {
			return "warn", err
		}
		defer unlock()
	}
	ctx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	n, err := a.camoNode(ctx, id)
	if err != nil {
		return "warn", err
	}
	if err = n.eligible(); err != nil {
		return "warn", err
	}
	ip, _, err := n.pinObserved(ctx, net.DefaultResolver.LookupNetIP, nil, a.SSHHistory)
	if err != nil {
		return "warn", err
	}
	domain := strings.ToLower(n.host)
	var data []byte
	if action != "check" {
		data, err = a.camoArchive(ctx, domain, n.name)
		// Repair can rebuild nginx using the existing site if the master has no generator.
		if err != nil && action != "repair" {
			return "error", fmt.Errorf("подготовка CAMO: %w", err)
		}
		if err != nil {
			data = nil
		}
		current, e := a.camoNode(ctx, id)
		if e != nil || current != n {
			return "warn", errors.New("параметры ноды изменились; повторите проверку")
		}
		action += "-confirm"
	}
	remote := "python3 -I -c " + ShellQuote(camoWebProgram) + " " + ShellQuote(domain) + " " + ShellQuote(action)
	if n.sharedSite() {
		remote += " local-tls"
	}
	cmd := n.command(ctx, ip, remote)
	if action != "check" {
		err = camoConfirm(ctx, cmd, data, func(probe context.Context, digest string) error {
			if e := verifyCamoHTTPS(probe, domain, net.JoinHostPort(ip.String(), "443"), digest, nil); e != nil {
				return e
			}
			current, e := a.camoNode(probe, id)
			if e != nil || current != n {
				return errors.New("параметры ноды изменились до подтверждения сайта")
			}
			return nil
		})
		if err != nil {
			return "error", err
		}
		if e := a.rememberSite(ctx, n); e != nil {
			return "warn", e
		}
		return "ok", nil
	}
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return "warn", errors.New("истекло время проверки CAMO; результат не подтверждён")
		}
		var x *exec.ExitError
		if errors.As(err, &x) {
			if reason := camoRefusal(ctx, x, x.Stderr); reason != nil {
				if x.ExitCode() == 255 {
					return "warn", reason
				}
				return "error", reason
			}
		}
		return "error", errors.New("CAMO: проверьте nginx, доступность 80/443, DNS и сертификат ноды")
	}
	digest, ok := strings.CutPrefix(strings.TrimSpace(string(out)), "CAMO_READY ")
	if !ok || len(digest) != 64 {
		return "error", errors.New("публикация CAMO не подтверждена")
	}
	if err = verifyCamoHTTPS(ctx, domain, net.JoinHostPort(ip.String(), "443"), digest, nil); err != nil {
		return "warn", err
	}
	return "ok", nil
}
func (a *API) CheckNodeCamo(ctx context.Context, id string) (string, string) {
	status, err := a.nodeSite(ctx, id, "check")
	if err != nil {
		return status, err.Error()
	}
	return status, "HTTPS с мастера: сертификат и содержимое CAMO проверены"
}
func (a *API) RepairNodeCamo(ctx context.Context, id string) error {
	_, err := a.nodeSite(ctx, id, "repair")
	return err
}

// Never hand the public web ports over to a transport on a managed site.
func (a *API) protectWebPorts(id, host string, old, next int, tr tunnel.Transport) error {
	if old == 443 && camoDomainOK(host) {
		var cfg, current string
		if err := a.Store.DB().QueryRow(`SELECT tunnel_cfg,tunnel FROM nodes WHERE id=? AND host=?`, id, host).Scan(&cfg, &current); err != nil {
			return errors.New("не подтверждено размещение сайта ноды")
		}
		if (camoTarget{host: host, port: old, transport: current, config: cfg}).sharedSite() && (next != 443 || realityNetwork(string(tr)) == "") {
			return errors.New("этот туннель обслуживает HTTPS на TCP 443; сначала требуется отдельный переход сайта")
		}
	}
	if tr.PortProtocol() == "udp" {
		return nil
	}
	var ssh int
	if err := a.Store.DB().QueryRow(`SELECT ssh_port FROM nodes WHERE id=? AND host=?`, id, host).Scan(&ssh); err != nil || ssh < 1 || ssh > 65535 {
		return errors.New("не подтверждён порт SSH")
	}
	if next == ssh {
		return errors.New("порт занят SSH ноды")
	}
	if camoDomainOK(host) && (next == 80 || next == 443) && old != next {
		return errors.New("этот порт зарезервирован для HTTP/HTTPS ноды")
	}
	return nil
}
