package tgproxy

// Manager — процесс telemt (Rust) для Telegram Web Proxy.
// Заменяет mtg-multi: telemt поддерживает base_path (/<slug>/) — нативно
// совместим со схемой XKIT. Carrier websocket-lanes — лучший анти-DPI.
// Decoy: http_upstream на camo-сайт (127.0.0.1:8081) — не-клиенты видят camo.
// SOCKS5 каскад через ноду (IP мастера не палится).
// MTProto убран — детектится ТСПУ, живёт час.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"github.com/kambarro/xkit-panel/internal/logx"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	telemtBin    = "/usr/local/bin/telemt"
	telemtConf   = "/etc/xkit-telemt/config.toml"
	webPort      = 18080 // loopback WEB relay (nginx /<slug>/ → сюда)
	telemtRepo   = "telemt/telemt"
	defaultCarrier = "websocket-lanes"
)

// Manager — один telemt процесс.
type Manager struct {
	mu         sync.Mutex
	cmd        *exec.Cmd
	webEnabled bool
	webSecret  string // dd + 32hex
	webSlug    string
	webAdTag   string
	carrier    string
	domain     string
	socks      string
	running    bool
	done       chan struct{}
}

// GenWebSecret — dd + 16 random bytes hex (padded intermediate).
func GenWebSecret() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "dd" + hex.EncodeToString(b), nil
}

// GenSlug — случайный base_path.
func GenSlug() string {
	b := make([]byte, 7)
	rand.Read(b)
	return strings.ToLower(base64.RawStdEncoding.EncodeToString(b))[:10]
}

// WebLink — tg://webproxy с base_path (telemt format).
// server = host%2Fslug (URL-encoded path), secret = dd + hex key.
func WebLink(domain, slug, ddSecret string) string {
	addr := domain + "/" + slug
	encoded := url.QueryEscape(addr)
	return fmt.Sprintf("tg://webproxy?server=%s&secret=%s", encoded, ddSecret)
}

// buildConfig — TOML для telemt.
func (m *Manager) buildConfig() string {
	var b strings.Builder
	b.WriteString("# XKIT Panel — telemt Web Proxy\n")
	b.WriteString("# auto-generated, не редактировать вручную\n\n")

	// Listener
	b.WriteString("[[server.listeners]]\n")
	b.WriteString(fmt.Sprintf("ip = \"127.0.0.1\"\n"))
	b.WriteString(fmt.Sprintf("port = %d\n", webPort))
	b.WriteString("transport = \"web\"\n\n")

	// WEB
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
	b.WriteString(fmt.Sprintf("public_addr = %q\n", m.domain+":443"))
	b.WriteString("\n[web.vhosts.decoy]\n")
	b.WriteString("type = \"http_upstream\"\n")
	b.WriteString("upstream = \"http://127.0.0.1:8081\"\n\n")

	// Profile (один общий)
	b.WriteString("[[web.vhosts.profiles]]\n")
	b.WriteString("user = \"default\"\n")
	b.WriteString("secret_mode = \"dd\"\n")
	b.WriteString(fmt.Sprintf("secret = %q\n", m.webSecret))
	b.WriteString("max_sessions = 4\n")
	if m.webAdTag != "" {
		b.WriteString(fmt.Sprintf("ad_tag = %q\n", m.webAdTag))
	}

	// SOCKS5 каскад
	if m.socks != "" {
		b.WriteString("\n[censorship]\n")
		b.WriteString(fmt.Sprintf("[censorship.network]\n"))
		b.WriteString(fmt.Sprintf("proxy = \"socks5://%s\"\n", m.socks))
	}

	return b.String()
}

// ErrNoSocksCascade — Telegram-прокси не стартует без SOCKS-каскада.
var ErrNoSocksCascade = fmt.Errorf("SOCKS-каскад не поднят — Telegram-прокси не стартует без каскада (палит IP мастера); дождитесь подъёма туннеля")

// Apply — пишет конфиг + перезапускает telemt.
func (m *Manager) Apply(domain string, webEnabled bool, webSecret, webSlug, adTag, carrier, socks string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.domain = domain
	m.webEnabled = webEnabled
	m.webSecret = webSecret
	m.webSlug = webSlug
	m.webAdTag = adTag
	m.carrier = carrier
	m.socks = socks

	if webEnabled && socks == "" {
		return ErrNoSocksCascade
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
	cmd := exec.Command(telemtBin, "--config", telemtConf)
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
	domain, webE, webS, webSl, adTag, carrier := m.domain, m.webEnabled, m.webSecret, m.webSlug, m.webAdTag, m.carrier
	m.mu.Unlock()
	if !webE {
		return nil
	}
	return m.Apply(domain, webE, webS, webSl, adTag, carrier, socks)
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

// NginxLocation — location /<slug>/ → WEB relay (loopback).
func NginxLocation(slug string) string {
	return fmt.Sprintf(`location /%s/ {
    proxy_pass http://127.0.0.1:%d;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
    proxy_buffering off;
}
`, slug, webPort)
}
