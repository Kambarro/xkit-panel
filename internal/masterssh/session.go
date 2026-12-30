package masterssh

import (
	"context"
	_ "embed"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

//go:embed session.py
var sessionProbe string

func checkSSH(args ...string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", append([]string{"-I", "-S", "-c", sessionProbe}, args...)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	return err == nil && string(out) == "ok\n"
}

func sessionAddr(raw string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(raw)
	return ip, err == nil && ip.Zone() == "" && !ip.Is4In6() && ip.IsGlobalUnicast()
}

func sessionPeer(port int, since int64) (string, error) {
	invalid := errors.New("не подтверждено прямое SSH-подключение к указанному порту")
	fields := strings.Split(os.Getenv("SSH_CONNECTION"), " ")
	if len(fields) != 4 || port < 1 || port > 65535 || fields[3] != strconv.Itoa(port) || os.Getenv("TMUX") != "" || os.Getenv("STY") != "" {
		return "", invalid
	}
	src, ok := sessionAddr(fields[0])
	dst, valid := sessionAddr(fields[2])
	sport, err := strconv.ParseUint(fields[1], 10, 16)
	if !ok || !valid || src.BitLen() != dst.BitLen() || src == dst || err != nil || sport == 0 || strconv.FormatUint(sport, 10) != fields[1] {
		return "", invalid
	}
	if !checkSSH("connection", src.String(), fields[1], dst.String(), fields[3], strconv.FormatInt(since, 10)) {
		return "", invalid
	}
	return src.String(), nil
}

// CurrentSession подтверждает оба конца TCP-соединения предка sshd.
func CurrentSession(port int) (string, error) { return sessionPeer(port, 0) }

func bootNanos() int64 {
	var now unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &now) != nil {
		return 0
	}
	return now.Nano()
}

// VerifyNewSession требует запуск обработчика соединения после since (наносекунды CLOCK_BOOTTIME).
func VerifyNewSession(port int, peer string, since int64) error {
	if since > 0 && since < bootNanos() {
		if got, err := sessionPeer(port, since); err == nil && got == peer {
			return nil
		}
	}
	return errors.New("нужен новый SSH-вход с того же IP без повторного использования соединения")
}

// ListenerPorts сверяет эффективный конфиг SSH с обоими слушателями и их владельцами.
func ListenerPorts(port int) error { return listenerPorts(port, "") }

// ListenerPair дополнительно требует семейство адреса peer на обоих портах.
func ListenerPair(port int, peer string) error {
	ip, ok := sessionAddr(peer)
	if !ok {
		return errors.New("некорректный IP резервного SSH-доступа")
	}
	if ip.Is4() {
		return listenerPorts(port, "0.0.0.0")
	}
	return listenerPorts(port, "[::]")
}

func listenerPorts(port int, required string) error {
	if port < 1 || port > 65535 || port == 22 || !checkSSH("listeners", strconv.Itoa(port), required) {
		return errors.New("не подтверждены слушатели sshd на рабочем и резервном портах")
	}
	return nil
}
