package systemapi

// server_info.go — общие хелперы для сводки «О сервере» (мастер API + бот /server).
// Чистые функции + кешированный публичный IP; используются и internal/api, и
// internal/bot — чтобы не дублировать логику и не тянуть зависимость bot→api.

import (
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

// publicIPCache — кеш внешнего IP (TTL 10 мин): ifconfig.me не дёргается на
// каждый запрос /api/server/info и /server бота.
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
	out, err := exec.Command("curl", "-s", "--max-time", "6", "ifconfig.me").Output()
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

// SetPublicIPCache — тест-хелпер: задаёт кеш напрямую (без сети).
func SetPublicIPCache(ip string) {
	publicIPMu.Lock()
	publicIPCache = ip
	publicIPCachedAt = time.Now()
	publicIPMu.Unlock()
}
