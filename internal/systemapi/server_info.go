package systemapi

// server_info.go — общие хелперы для сводки «О сервере» (мастер API + бот /server).
// Чистые функции + кешированный публичный IP; используются и internal/api, и
// internal/bot — чтобы не дублировать логику и не тянуть зависимость bot→api.

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// sshPortFile — куда install.sh записывает SSH-порт мастера (0600).
const sshPortFile = "/var/lib/xkit-panel/ssh_port"

// dataDir — каталог данных панели (first-login.txt, ssh_port).
const dataDir = "/var/lib/xkit-panel"

// OSRelease — PRETTY_NAME из /etc/os-release ( Debian 12 / Ubuntu 24.04 …).
// Пустая строка, если файл недоступен.
func OSRelease() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return ""
}

// KernelVersion — выпуск ядра (uname -r).
func KernelVersion() string {
	return CmdOut("uname", "-r")
}

// InstallDate — дата установки панели: mtime first-login.txt (bootstrap пишет
// реквизиты при первом входе), иначе mtime каталога данных. Формат YYYY-MM-DD.
func InstallDate() string {
	for _, p := range []string{dataDir + "/first-login.txt", dataDir} {
		if fi, err := os.Stat(p); err == nil {
			return fi.ModTime().Format("2006-01-02")
		}
	}
	return ""
}

// SSHPortFromFile — SSH-порт мастера из /var/lib/xkit-panel/ssh_port (install.sh).
// Пустая строка, если файла нет или содержимое не число.
func SSHPortFromFile() string {
	data, err := os.ReadFile(sshPortFile)
	if err != nil {
		return ""
	}
	p := strings.TrimSpace(string(data))
	if p == "" {
		return ""
	}
	for _, r := range p {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return p
}

// publicIPCache — кеш внешнего IP (TTL 10 мин): отдельно для SSH.
var (
	publicIPMu       sync.Mutex
	publicIPCache    string
	publicIPCachedAt time.Time
)

// FetchPublicIP — внешний IP через ifconfig.me (валидация ParseIP, кеш 10 мин).
// Переменная (не метод), чтобы тест подменял её без запуска сети.
var FetchPublicIP = func() string {
	publicIPMu.Lock()
	defer publicIPMu.Unlock()
	if publicIPCache != "" && time.Since(publicIPCachedAt) < 10*time.Minute {
		return publicIPCache
	}
	out, err := exec.Command("curl", "-s", "--max-time", "6", "https://ifconfig.me/ip").Output()
	if err != nil {
		return publicIPCache // отдаём прежний (возможно пустой), не плодим запросы
	}
	ip := strings.TrimSpace(string(out))
	if net.ParseIP(ip) == nil {
		return publicIPCache
	}
	publicIPCache = ip
	publicIPCachedAt = time.Now()
	return ip
}

// PublicAddress distinguishes missing local connectivity from an inconclusive probe.
type PublicAddress struct{ IP, Status string }
type PublicIPs struct{ V4, V6 PublicAddress }

func (p PublicIPs) Preferred() string {
	if p.V4.IP != "" {
		return p.V4.IP
	}
	return p.V6.IP
}

// WithOverride preserves the bot's configured address without hiding the other family.
func (p PublicIPs) WithOverride(value string) PublicIPs {
	if ip := net.ParseIP(value); ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
		a := PublicAddress{ip.String(), "ok"}
		if ip.To4() != nil {
			p.V4 = a
		} else {
			p.V6 = a
		}
	}
	return p
}

type familyCache struct {
	mu     sync.Mutex
	result PublicAddress
	until  time.Time
}
type publicIPCachePair struct{ v4, v6 familyCache }

var serverIPs publicIPCachePair

// FetchPublicIPs is separate from SSH's automatic family selection and stale fallback.
var FetchPublicIPs = func() PublicIPs { return serverIPs.lookup(probeIP, net.InterfaceAddrs) }

func probeIP(flag string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "curl", "-q", flag, "-fsS", "--noproxy", "*",
		"--max-time", "4", "--connect-timeout", "2", "--max-filesize", "128", "https://ifconfig.me/ip").Output()
	return strings.TrimSpace(string(out)), err
}

type ipProbe func(string) (string, error)
type localAddresses func() ([]net.Addr, error)

func (c *publicIPCachePair) lookup(probe ipProbe, local localAddresses) PublicIPs {
	v6 := make(chan PublicAddress, 1)
	go func() { v6 <- c.v6.get("-6", probe, local) }()
	return PublicIPs{c.v4.get("-4", probe, local), <-v6}
}

func (c *familyCache) get(flag string, probe ipProbe, local localAddresses) PublicAddress {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Now().Before(c.until) {
		return c.result
	}
	c.result = detectAddress(flag, probe, local)
	ttl := 10 * time.Minute
	if c.result.Status != "ok" {
		ttl = time.Minute
	}
	c.until = time.Now().Add(ttl)
	return c.result
}

func detectAddress(flag string, probe ipProbe, local localAddresses) PublicAddress {
	raw, err := probe(flag)
	failed := PublicAddress{Status: "error"}
	if err == nil {
		ip := net.ParseIP(strings.TrimSpace(raw))
		if ip == nil || (ip.To4() != nil) != (flag == "-4") || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			return failed
		}
		return PublicAddress{ip.String(), "ok"}
	}
	// A timeout or DNS failure alone cannot prove absence. Include private
	// interface addresses: the master may reach the Internet through NAT.
	addrs, err := local()
	if err != nil {
		return failed
	}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok || (n.IP.IsGlobalUnicast() && (n.IP.To4() != nil) == (flag == "-4")) {
			return failed
		}
	}
	return PublicAddress{Status: "absent"}
}

// BackupAddresses must not contact a third party to create or preview a copy.
// A fresh observation takes precedence. Ambiguous local addresses stay unknown.
func BackupAddresses() PublicIPs {
	cached := func(c *familyCache) PublicAddress {
		c.mu.Lock()
		defer c.mu.Unlock()
		if time.Now().Before(c.until) && c.result.Status == "ok" {
			return c.result
		}
		return PublicAddress{}
	}
	ips := PublicIPs{cached(&serverIPs.v4), cached(&serverIPs.v6)}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ips
	}
	for _, family := range []*PublicAddress{&ips.V4, &ips.V6} {
		if family.IP != "" {
			continue
		}
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || !n.IP.IsGlobalUnicast() || n.IP.IsPrivate() || (n.IP.To4() != nil) != (family == &ips.V4) {
				continue
			}
			if family.IP != "" && family.IP != n.IP.String() {
				*family = PublicAddress{}
				break
			}
			*family = PublicAddress{IP: n.IP.String(), Status: "local"}
		}
	}
	return ips
}
