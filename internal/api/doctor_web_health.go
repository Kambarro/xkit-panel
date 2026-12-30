package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/util"
)

const webBackup = nginxConfPath + ".doctor.bak"

// A port range or a quoted listener can also claim the plaintext fallback.
// Only the package's plain HTTP listeners may accompany this vhost.
var webHTTPListener = regexp.MustCompile(`\blisten\s+(?:\[::\]:)?80\s*;`)

// nginx starts comments only between tokens. A '#' inside an argument
// must not hide a later listen directive on the same line.
func webConfWithoutComments(dump []byte) []byte {
	conf := bytes.Clone(dump)
	var quote byte
	between := true
	for i := 0; i < len(conf); i++ {
		c := conf[i]
		switch {
		case c == '\\':
			i++
			between = false
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case between && (c == '\'' || c == '"'):
			quote, between = c, false
		case between && c == '#':
			for i < len(conf) && conf[i] != '\n' {
				conf[i] = ' '
				i++
			}
		default:
			between = strings.IndexByte(" \t\r\n;{", c) >= 0 || between && c == '}'
		}
	}
	return conf
}

var errWebChanged = errors.New("Состояние изменилось. Повторите диагностику")
var errWebManual = errors.New("Восстановление не подтверждено. Проверьте конфигурацию и службу вручную через SSH")

// A service name or an active exit code alone is not permission to change it.
func webServicePID(ctx context.Context, name string) string {
	out, err := exec.CommandContext(ctx, "systemctl", "show", name, "--all", "-p", "LoadState,ActiveState,SubState,MainPID,FragmentPath,DropInPaths,NeedDaemonReload").Output()
	if err != nil {
		return ""
	}
	fields := map[string]string{}
	for line := range strings.Lines(string(out)) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		fields[k] = v
	}
	pid, unit := fields["MainPID"], fields["FragmentPath"]
	n, err := strconv.Atoi(pid)
	if _, ok := fields["DropInPaths"]; !ok || err != nil || n < 2 || fields["LoadState"] != "loaded" || fields["ActiveState"] != "active" || fields["SubState"] != "running" || fields["NeedDaemonReload"] != "no" || fields["DropInPaths"] != "" {
		return ""
	}
	bin, err := os.Readlink("/proc/" + pid + "/exe")
	if err != nil {
		return ""
	}
	switch name {
	case "nginx":
		args, e := os.ReadFile("/proc/" + pid + "/cmdline")
		if e != nil || !strings.HasPrefix(string(args), "nginx: master process ") || strings.Contains(string(args), " -c") && !strings.HasSuffix(strings.TrimRight(string(args), "\x00"), " -c /etc/nginx/nginx.conf") {
			return ""
		}
		if bin != "/usr/sbin/nginx" || (unit != "/usr/lib/systemd/system/nginx.service" && unit != "/lib/systemd/system/nginx.service") {
			return ""
		}
	case "xray":
		if bin != "/usr/local/bin/xray" || unit != "/etc/systemd/system/xray.service" {
			return ""
		}
		args, err := os.ReadFile("/proc/" + pid + "/cmdline")
		if err != nil || string(args) != bin+"\x00run\x00-config\x00"+masterConfigPath+"\x00" {
			return ""
		}
	default:
		return ""
	}
	return pid
}

type webSite struct {
	conf, next, pid string
	mode            os.FileMode
	leaf            *x509.Certificate
	size            int64
	index           [32]byte
	other           [32]byte
	covers          *coverLayout
}

func (s *Server) webPanel() *webSite {
	conf, mode, err := panelNginxFile(nginxConfPath)
	if err != nil || s.HealthURL() != panelupdate.PanelHealthURL {
		return nil
	}
	next, err := splitNginxAPI(conf, s.apiPrefix, s.domain)
	if err != nil {
		return nil
	}
	// Do not race recovery of a previously interrupted API migration.
	state, perm, e := panelNginxFile(nginxConfPath + ".api-state")
	if !os.IsNotExist(e) && (e != nil || perm != 0600 || state != "applied\n") {
		return nil
	}
	if os.IsNotExist(e) {
		if _, err := os.Lstat(nginxConfPath + ".pre-api.bak"); !os.IsNotExist(err) {
			return nil
		}
	}
	next = strings.Replace(next, "    listen 127.0.0.1:8081;\n", "    listen 127.0.0.1:8081 bind;\n", 1)
	return &webSite{conf: conf, next: next, mode: mode}
}

func (s *Server) webSite(ctx context.Context) *webSite {
	w := s.webPanel()
	if w == nil {
		return nil
	}
	conf := w.conf
	pid := webServicePID(ctx, "nginx")
	if pid == "" {
		return nil
	}
	// -T validates every include. Never log the dump or diagnostics (secret locations).
	cmd := exec.CommandContext(ctx, "nginx", "-T")
	var diagnostic bytes.Buffer
	cmd.Stderr = &diagnostic
	dump, err := cmd.Output()
	section := []byte("# configuration file " + nginxConfPath + ":\n" + conf + "\n")
	if err != nil || bytes.Count(dump, section) != 1 || strings.Contains(diagnostic.String(), "conflicting server name") {
		return nil
	}
	other := bytes.Replace(dump, section, nil, 1)
	if coverFilesPresent() || bytes.Contains(other, []byte("# configuration file "+coverPrefix)) {
		w.covers = coverFiles(ctx, s.domain, conf)
		if w.covers == nil || w.covers.dump() != string(dump) || w.next != conf || coverPID() != pid || coverWorkers(pid, w.covers.latest) == "" {
			return nil
		}
	} else if bytes.Contains(webHTTPListener.ReplaceAll(webConfWithoutComments(other), nil), []byte("listen")) {
		return nil
	}
	w.pid, w.other = pid, sha256.Sum256(other)
	return s.webContent(w)
}

func (s *Server) webContent(w *webSite) *webSite {
	conf := w.conf
	root := "/var/www/camo"
	if strings.Contains(conf, "root /var/www/camo-custom;") {
		root += "-custom"
	}
	path := root + "/index.html"
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() >= 64<<20 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	if st, e := f.Stat(); e != nil || !os.SameFile(st, fi) {
		return nil
	}
	h := sha256.New()
	if n, e := io.Copy(h, io.LimitReader(f, fi.Size()+1)); e != nil || n != fi.Size() {
		return nil
	}
	cert, err := os.ReadFile("/etc/letsencrypt/live/" + s.domain + "/fullchain.pem")
	if err != nil || !strings.Contains(conf, "ssl_certificate /etc/letsencrypt/live/"+s.domain+"/fullchain.pem;") {
		return nil
	}
	block, chain := pem.Decode(cert)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	intermediates := x509.NewCertPool()
	intermediates.AppendCertsFromPEM(chain)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: s.domain, Intermediates: intermediates}); err != nil {
		return nil
	}
	w.index, w.size, w.leaf = [32]byte(h.Sum(nil)), fi.Size(), leaf
	return w
}

func (w *webSite) stamp(id string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s:%s:%o:%x:%x:%x:%s", id, w.pid, w.mode, w.other, w.index, sha256.Sum256(w.leaf.Raw), w.conf))))
}

type siteReply int

const (
	siteUnknown siteReply = iota
	siteOK
	siteSilent
)

// Only a refused connection or our own timeout is silence. A different page,
// redirect, 403 or TLS error needs investigation, not a service restart.
func (w *webSite) probe(parent context.Context, domain, port string) siteReply {
	return w.probeAddress(parent, domain, "127.0.0.1", port, domain)
}

func (w *webSite) probeAddress(parent context.Context, domain, address, port, host string) siteReply {
	ctx, stop := context.WithTimeout(parent, 1500*time.Millisecond)
	defer stop()
	scheme := "https"
	if port == "8081" {
		scheme = "http"
	}
	req, err := http.NewRequestWithContext(ctx, "GET", scheme+"://"+address+":"+port+"/", nil)
	if err != nil {
		return siteUnknown
	}
	req.Host = host
	tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, TLSClientConfig: &tls.Config{ServerName: domain}}
	res, err := tr.RoundTrip(req)
	if err != nil {
		if parent.Err() == nil && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.ECONNREFUSED)) {
			return siteSilent
		}
		return siteUnknown
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || scheme == "https" && (res.TLS == nil || !res.TLS.PeerCertificates[0].Equal(w.leaf)) {
		return siteUnknown
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(res.Body, w.size+1))
	if err != nil || n != w.size || !bytes.Equal(h.Sum(nil), w.index[:]) {
		return siteUnknown
	}
	return siteOK
}

func webListeners(ctx context.Context, port string) ([]byte, error) {
	return exec.CommandContext(ctx, "ss", "-Hlnpt", "sport = :"+port).Output()
}

func webSocket(ctx context.Context, pid, port string) bool {
	out, err := webListeners(ctx, port)
	return err == nil && ownsWebListeners(out, pid, port)
}

func ownsWebListeners(out []byte, pid, port string) bool {
	if pid == "" || len(out) == 0 {
		return false
	}
	// The installer can bind api-in and the gRPC service on the same port.
	owner := "pid=" + pid + ","
	for line := range strings.Lines(string(out)) {
		fields := strings.Fields(line)
		if len(fields) < 5 || !strings.Contains(line, owner) {
			return false
		}
		if (port == "8443" || port == "8081" || port == "62789") && fields[3] != "127.0.0.1:"+port {
			return false
		}
		if port == "62789" && strings.Count(line, "pid=") != strings.Count(line, owner) {
			return false
		}
	}
	return true
}

func (w *webSite) ownsSockets(ctx context.Context) bool {
	if w.covers != nil {
		return w.covers.sockets(ctx, w.pid, 8443)
	}
	if !webSocket(ctx, w.pid, "8081") {
		return false
	}
	addr := "127.0.0.1:8443"
	if strings.Contains(w.conf, "    listen 8443 ssl;\n") {
		addr = "0.0.0.0:8443"
	}
	out, err := webListeners(ctx, "8443")
	fields := strings.Fields(string(out))
	return err == nil && len(fields) >= 5 && fields[3] == addr && strings.Count(strings.TrimSpace(string(out)), "\n") == 0 && ownsWebListeners(out, w.pid, "")
}

func (w *webSite) workers() []string {
	children, err := os.ReadFile("/proc/" + w.pid + "/task/" + w.pid + "/children")
	if err != nil {
		return nil
	}
	var workers []string
	for _, pid := range strings.Fields(string(children)) {
		cmd, _ := os.ReadFile("/proc/" + pid + "/cmdline")
		if strings.TrimRight(string(cmd), "\x00") == "nginx: worker process" {
			workers = append(workers, pid)
		}
	}
	return workers
}

func (s *Server) doctorWebHealth(ctx context.Context) ([]DoctorCheck, map[string]string) {
	checks, stamps, _ := s.inspectWebHealth(ctx)
	return checks, stamps
}

func (s *Server) inspectWebHealth(parent context.Context) ([]DoctorCheck, map[string]string, *webSite) {
	ctx, stop := context.WithTimeout(parent, 20*time.Second)
	defer stop()
	checks := []DoctorCheck{
		{ID: "nginx_config", Name: "Конфигурация nginx", Status: "info", Detail: "Штатная конфигурация работающего nginx не подтверждена. Проверьте её вручную"},
		{ID: "nginx_response", Name: "Ответ nginx", Status: "info", Detail: "Локальный сайт nginx не подтверждён"},
		{ID: "xray_response", Name: "Ответ Xray", Status: "info", Detail: "Для проверки Xray нужен работающий сайт nginx"},
	}
	stamps := map[string]string{}
	w := s.webSite(ctx)
	if w == nil {
		return checks, stamps, nil
	}
	cfg, ng := &checks[0], &checks[1]
	if !w.ownsSockets(ctx) {
		ng.Detail = "Проверьте владельца HTTPS и локальную привязку порта 8081"
		return checks, stamps, w
	}
	if w.next == w.conf {
		cfg.Status, cfg.Detail = "ok", "Штатная конфигурация nginx актуальна"
	} else {
		cfg.Detail = "Обнаружен старый шаблон nginx. Сначала проверьте доступность сайта"
	}
	result := w.probe(ctx, s.domain, "8443")
	if result == siteSilent && w.probe(ctx, s.domain, "8081") == siteSilent && w.probe(ctx, s.domain, "8443") == siteSilent && ctx.Err() == nil && webServicePID(ctx, "nginx") == w.pid {
		ng.Status, ng.Fixable, ng.FixLabel = "error", true, "Перечитать настройки nginx"
		ng.Detail = "nginx запущен, но сайт не отвечает на повторные запросы. При перечитывании настроек возможен краткий перерыв связи"
		stamps[ng.ID] = w.stamp(ng.ID)
	}
	if result == siteOK && w.probe(ctx, s.domain, "8081") == siteOK {
		ng.Status, ng.Detail = "ok", "Локальный HTTPS и содержимое сайта проверены"
		s.inspectWebXray(ctx, w, &checks[2], stamps)
		if w.next != w.conf && ctx.Err() == nil {
			b, m, e := panelNginxFile(webBackup)
			if !os.IsNotExist(e) && (e != nil || m != 0600 || b != w.conf) {
				cfg.Detail = "Проверьте резерв xkit-panel.conf.doctor.bak вручную"
				return checks, stamps, w
			}
			cfg.Status, cfg.Fixable, cfg.FixLabel = "warn", true, "Обновить шаблон nginx"
			cfg.Detail = "Устарел штатный шаблон nginx. Панель сохранит копию и перечитает настройки. Возможен краткий перерыв связи"
			stamps[cfg.ID] = w.stamp(cfg.ID)
		}
	}
	return checks, stamps, w
}

// The caller consumes the owner's confirmation and holds .restore.lock through verification.
func (s *Server) repairWebHealth(ctx context.Context, id, stamp string) error {
	if stamp == "" || ctx.Err() != nil {
		return errWebChanged
	}
	_, stamps, w := s.inspectWebHealth(ctx)
	if stamps[id] != stamp || ctx.Err() != nil {
		return errWebChanged
	}
	if id == "xray_response" {
		return s.restartWebXray(ctx, w, stamp)
	}
	if id == "nginx_response" {
		if !s.reloadWeb(ctx, w) {
			return errWebManual
		}
		return nil
	}
	if id != "nginx_config" {
		return errWebChanged
	}
	return s.updateWebConfig(ctx, w)
}

func (s *Server) reloadWeb(ctx context.Context, w *webSite) bool {
	if exec.CommandContext(ctx, "nginx", "-t").Run() != nil {
		return false
	}
	live := s.webSite(ctx)
	if live == nil || live.stamp("") != w.stamp("") || !w.ownsSockets(ctx) {
		return false
	}
	before := w.workers()
	if exec.CommandContext(ctx, "systemctl", "reload", "nginx").Run() != nil {
		return false
	}
	for range 10 {
		if ctx.Err() != nil {
			return false
		}
		time.Sleep(150 * time.Millisecond)
		if !slices.ContainsFunc(w.workers(), func(pid string) bool { return !slices.Contains(before, pid) }) {
			continue
		}
		if w.probe(ctx, s.domain, "8443") == siteOK && w.probe(ctx, s.domain, "8081") == siteOK && w.ownsSockets(ctx) {
			live = s.webSite(ctx)
			return live != nil && live.stamp("") == w.stamp("")
		}
	}
	return false
}

// Never replace an unrelated backup, even when it appeared after inspection.
func saveWebBackup(path string, data []byte) bool {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err == nil {
		_, writeErr := f.Write(data)
		if errors.Join(writeErr, f.Sync(), f.Close()) != nil {
			return false
		}
		dir, e := os.Open(filepath.Dir(path))
		if e != nil {
			return false
		}
		defer dir.Close()
		if dir.Sync() != nil {
			return false
		}
	} else if !os.IsExist(err) {
		return false
	}
	st, e := os.Lstat(path)
	if e != nil || st.Mode() != 0600 || st.Size() != int64(len(data)) {
		return false
	}
	stat := st.Sys().(*syscall.Stat_t)
	if stat.Nlink != 1 || int(stat.Uid) != os.Geteuid() {
		return false
	}
	saved, e := os.ReadFile(path)
	return e == nil && bytes.Equal(saved, data)
}

func (s *Server) updateWebConfig(ctx context.Context, w *webSite) error {
	if !saveWebBackup(webBackup, []byte(w.conf)) {
		return errWebManual
	}
	matches := func(expected string) bool {
		c, m, e := panelNginxFile(nginxConfPath)
		return e == nil && c == expected && m == w.mode
	}
	if live := s.webSite(ctx); live == nil || live.stamp("") != w.stamp("") || !matches(w.conf) || ctx.Err() != nil {
		return errWebChanged
	}
	next := *w
	next.conf = next.next
	if util.WriteFileAtomic(nginxConfPath, []byte(next.conf), w.mode) == nil && s.reloadWeb(ctx, &next) {
		return nil
	}
	rb, stop := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer stop()
	if matches(next.conf) && util.WriteFileAtomic(nginxConfPath, []byte(w.conf), w.mode) == nil && s.reloadWeb(rb, w) {
		return errors.New("Обновление nginx не удалось. Прежняя конфигурация восстановлена")
	}
	return errors.New("Откат nginx не подтверждён. Проверьте службу и резерв xkit-panel.conf.doctor.bak вручную через SSH")
}
