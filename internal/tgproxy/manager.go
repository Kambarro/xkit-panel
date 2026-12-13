package tgproxy

// Manager — процесс telemt (Rust) для Telegram Web Proxy.
// Заменяет mtg-multi: telemt поддерживает base_path (/<slug>/) — нативно
// совместим со схемой XKIT. Carrier websocket-lanes — лучший анти-DPI.
// Decoy: http_upstream на camo-сайт (127.0.0.1:8081) — не-клиенты видят camo.
// SOCKS5 каскад через ноду (IP мастера не палится) — top-level [[upstreams]].
// MTProto убран — детектится ТСПУ, живёт час.
//
// Schema source: upstream docs_WEB_WEB_PROXY.en.md + real binary tag 3.5.17.
// Config verified loading against real binary in scratch (no schema errors).

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/logx"
)

const (
	telemtBin       = "/usr/local/bin/telemt"
	telemtConf      = "/etc/xkit-telemt/config.toml"
	webPort         = 18080 // loopback WEB relay (nginx /<slug>/ → сюда)
	camoPort        = 8081  // camo site loopback (decoy http_upstream target)
	telemtRepo      = "telemt/telemt"
	telemtPinnedTag = "3.5.17"
	defaultCarrier  = "websocket-lanes"
)

// Manager — один telemt процесс.
type Manager struct {
	mu         sync.Mutex
	cmd        *exec.Cmd
	webEnabled bool
	webSecret  string // "dd" + 32hex (stored; access.users gets raw 32hex)
	webSlug    string
	webAdTag   string
	carrier    string
	domain     string
	publicIP   string // concrete public IP for public_addr=IP:443
	socks      string // SOCKS5 addr (127.0.0.1:port) from SSH tunnel
	running    bool
	done       chan struct{}
}

// GenWebSecret — dd + 16 random bytes hex (34 chars total).
// Stored as tg_web_secret; access.users gets raw 32hex (dd prefix stripped).
func GenWebSecret() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "dd" + hex.EncodeToString(b), nil
}

// GenSlug — URL-safe canonical base_path segment.
// Upstream contract: [A-Za-z0-9][A-Za-z0-9_-]* — hex guarantees [0-9a-f] first char.
func GenSlug() string {
	b := make([]byte, 5)
	rand.Read(b)
	return hex.EncodeToString(b) // 10 hex chars, always canonical
}

// WebLink — tg://webproxy link (upstream WEB contract).
// Path link (non-empty slug): server=HOST/slug (percent-encoded),
// secret=base64url(0x70 || client_secret) where client_secret=0xdd||raw16 in dd mode.
// Root link (empty slug): legacy hexadecimal secret.
func WebLink(domain, slug, ddSecret string) string {
	if slug == "" {
		return fmt.Sprintf("tg://webproxy?server=%s&secret=%s",
			url.QueryEscape(domain), ddSecret)
	}
	rawHex := strings.TrimPrefix(ddSecret, "dd")
	rawBytes, err := hex.DecodeString(rawHex)
	if err != nil || len(rawBytes) != 16 {
		// fallback: root format if secret is malformed
		return fmt.Sprintf("tg://webproxy?server=%s&secret=%s",
			url.QueryEscape(domain), ddSecret)
	}
	buf := make([]byte, 0, 18)
	buf = append(buf, 0x70, 0xdd)
	buf = append(buf, rawBytes...)
	secretB64 := base64.RawURLEncoding.EncodeToString(buf)
	addr := domain + "/" + slug
	return fmt.Sprintf("tg://webproxy?server=%s&secret=%s",
		url.QueryEscape(addr), secretB64)
}

// buildConfig — TOML для telemt 3.5.17 WEB mode.
// Verified against real binary: no schema errors (decoy.mode, public_addr=IP:443,
// [access.users], web_trusted_proxy_cidrs, [[upstreams]] type=socks5).
func (m *Manager) buildConfig() string {
	var b strings.Builder
	b.WriteString("# XKIT Panel — telemt Web Proxy\n")
	b.WriteString("# auto-generated, не редактировать вручную\n\n")

	// General: middle proxy mode, fail-closed (no direct fallback), ad_tag
	b.WriteString("[general]\n")
	b.WriteString("use_middle_proxy = true\n")
	b.WriteString("me2dc_fallback = false\n")
	if m.webAdTag != "" {
		b.WriteString(fmt.Sprintf("ad_tag = %q\n", m.webAdTag))
	}
	b.WriteString("\n[general.modes]\nclassic = false\nsecure = true\ntls = false\n\n")

	// Links: show the default user
	b.WriteString("[general.links]\nshow = [\"default\"]\n\n")

	// Server
	b.WriteString("[server]\n")
	b.WriteString(fmt.Sprintf("port = %d\n\n", webPort))

	// Listener: loopback WEB, trusted proxy = nginx (immediate peer only)
	b.WriteString("[[server.listeners]]\n")
	b.WriteString("ip = \"127.0.0.1\"\n")
	b.WriteString(fmt.Sprintf("port = %d\n", webPort))
	b.WriteString("transport = \"web\"\n")
	b.WriteString("proxy_protocol = false\n")
	b.WriteString("web_client_ip_source = \"x_forwarded_for\"\n")
	b.WriteString("web_trusted_proxy_cidrs = [\"127.0.0.1/32\"]\n\n")

	// Access user: raw 32 hex (strip dd prefix from stored ddSecret)
	b.WriteString("[access.users]\n")
	rawHex := strings.TrimPrefix(m.webSecret, "dd")
	b.WriteString(fmt.Sprintf("default = %q\n\n", rawHex))

	// WEB section
	b.WriteString("[web]\n")
	b.WriteString("enabled = true\n")
	carrier := m.carrier
	if carrier == "" {
		carrier = defaultCarrier
	}
	b.WriteString(fmt.Sprintf("carrier = %q\n\n", carrier))

	// Vhost
	b.WriteString("[[web.vhosts]]\n")
	b.WriteString(fmt.Sprintf("host = %q\n", m.domain))
	b.WriteString(fmt.Sprintf("base_path = %q\n", m.webSlug))
	// public_addr: concrete public IP:443 (upstream requires IP, not hostname)
	// net.JoinHostPort handles IPv6 bracketing: [::1]:443 not ::1:443
	pubAddr := net.JoinHostPort(m.publicIP, "443")
	b.WriteString(fmt.Sprintf("public_addr = %q\n\n", pubAddr))

	// Decoy: http_upstream to camo site (loopback)
	b.WriteString("[web.vhosts.decoy]\n")
	b.WriteString("mode = \"http_upstream\"\n")
	b.WriteString(fmt.Sprintf("upstream = \"http://127.0.0.1:%d\"\n\n", camoPort))

	// Profile: references access.users["default"], dd mode
	b.WriteString("[[web.vhosts.profiles]]\n")
	b.WriteString("user = \"default\"\n")
	b.WriteString("secret_mode = \"dd\"\n")
	b.WriteString("max_sessions = 4\n")
	b.WriteString("max_streams = 512\n")
	b.WriteString("max_streams_per_session = 64\n")

	// SOCKS5 upstream (cascade through node — fail-closed via me2dc_fallback=false)
	if m.socks != "" {
		b.WriteString("\n[[upstreams]]\n")
		b.WriteString("type = \"socks5\"\n")
		b.WriteString(fmt.Sprintf("address = %q\n", m.socks))
		b.WriteString("enabled = true\n")
	}

	return b.String()
}

// ErrNoSocksCascade — Telegram-прокси не стартует без SOCKS-каскада.
var ErrNoSocksCascade = fmt.Errorf("SOCKS-каскад не поднят — Telegram-прокси не стартует без каскада (палит IP мастера); дождитесь подъёма туннеля")

// Apply — пишет конфиг + перезапускает telemt.
// publicIP — конкретный публичный IP для public_addr=IP:443 (upstream requirement).
func (m *Manager) Apply(domain string, webEnabled bool, webSecret, webSlug, adTag, carrier, socks, publicIP string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.domain = domain
	m.webEnabled = webEnabled
	m.webSecret = webSecret
	m.webSlug = webSlug
	m.webAdTag = adTag
	m.carrier = carrier
	m.socks = socks
	m.publicIP = publicIP

	// fail-closed: без SOCKS не стартуем (не палит IP мастера прямым выходом)
	if webEnabled && socks == "" {
		return ErrNoSocksCascade
	}
	// public_addr требует конкретный IP (upstream binary rejects hostname/empty)
	if webEnabled && publicIP == "" {
		return fmt.Errorf("public IP недоступен — telemt требует конкретный IP для public_addr")
	}

	if !webEnabled {
		m.stopLocked()
		return nil
	}

	if _, err := os.Stat(telemtBin); err != nil {
		return fmt.Errorf("telemt не установлен (%s) — установите через панель", telemtBin)
	}
	os.MkdirAll("/etc/xkit-telemt", 0700)
	conf := m.buildConfig()
	if err := os.WriteFile(telemtConf, []byte(conf), 0600); err != nil {
		return err
	}

	m.stopLocked()
	// CLI: positional config path (upstream has no --config flag)
	cmd := exec.Command(telemtBin, telemtConf)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("telemt start: %w", err)
	}
	m.cmd = cmd
	m.running = true
	done := make(chan struct{})
	m.done = done
	go func() {
		cmd.Wait()
		close(done)
		m.mu.Lock()
		if m.cmd == cmd {
			m.running = false
		}
		m.mu.Unlock()
	}()
	select {
	case <-done:
		m.running = false
		return fmt.Errorf("telemt завершился сразу после старта — проверьте конфиг/порт")
	case <-time.After(1500 * time.Millisecond):
	}
	logx.Component("tgproxy").Info("telemt запущен", "web", webEnabled, "slug", webSlug, "carrier", carrier, "socks", socks)
	return nil
}

// RestartWithSocks — перезапуск с новым SOCKS (нода сменилась).
func (m *Manager) RestartWithSocks(socks string) error {
	m.mu.Lock()
	domain, webE, webS, webSl, adTag, carrier, pubIP := m.domain, m.webEnabled, m.webSecret, m.webSlug, m.webAdTag, m.carrier, m.publicIP
	m.mu.Unlock()
	if !webE {
		return nil
	}
	return m.Apply(domain, webE, webS, webSl, adTag, carrier, socks, pubIP)
}

// Stop — гасит процесс.
func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked()
}

func (m *Manager) stopLocked() {
	if m.cmd != nil && m.cmd.Process != nil {
		syscall.Kill(-m.cmd.Process.Pid, syscall.SIGTERM)
		if m.done != nil {
			select {
			case <-m.done:
			case <-time.After(3 * time.Second):
				syscall.Kill(-m.cmd.Process.Pid, syscall.SIGKILL)
			}
		}
	}
	m.done = nil
	m.cmd = nil
	m.running = false
}

// Status — состояние.
func (m *Manager) Status() (running, webEnabled bool, webSecret, webSlug, carrier string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.running, m.webEnabled, m.webSecret, m.webSlug, m.carrier
}

// TelemtBin — path to the telemt binary (for install checks).
func TelemtBin() string { return telemtBin }

// TelemtPinnedTag — fallback version for missing binary install.
func TelemtPinnedTag() string { return telemtPinnedTag }

// NginxLocation — location блок для nginx: ^~ /slug/ → WEB relay (loopback).
// upstream contract: proxy_pass без URI, ^~ prefix, exact no-slash location.
// Both locations set Host+X-Forwarded-For so the telemt vhost matcher works.
func NginxLocation(slug string) string {
	return fmt.Sprintf(`location ^~ /%s/ {
    proxy_pass http://127.0.0.1:%d;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $http_connection;
    proxy_read_timeout 65s;
    proxy_send_timeout 65s;
    proxy_request_buffering off;
    proxy_buffering off;
    proxy_next_upstream off;
}
location = /%s {
    proxy_pass http://127.0.0.1:%d;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
}
`, slug, webPort, slug, webPort)
}
