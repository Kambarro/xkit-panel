package firewall

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const tag = "XKIT:auto"
const legacy = "XKIT:xhttp"
const Both = "tcp,udp"

var errUFWNotInstalled = errors.New("ufw не установлен (image без пакета)")
var rulesMu sync.Mutex

func ufw(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ufw", args...)
	if errors.Is(cmd.Err, exec.ErrNotFound) {
		return "", errUFWNotInstalled
	}
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("ufw %s: %w", strings.Join(args, " "), err)
	}
	return string(out), nil
}

func UFWActive() bool {
	out, err := ufw("status")
	return err == nil && activeStatus(out)
}

func activeStatus(status string) bool {
	first, _, _ := strings.Cut(status, "\n")
	return strings.TrimSpace(first) == "Status: active"
}

var interfaceAddrs = net.InterfaceAddrs

func Inspect() (Snapshot, error) {
	out, err := ufw("status", "verbose")
	if err != nil {
		return Snapshot{}, err
	}
	s, err := parse(out, false)
	if err != nil || s.ipv6 {
		return s, err
	}
	// Пустая секция IPv6 не означает, что мастер доступен только по IPv4.
	addrs, err := interfaceAddrs()
	if err != nil {
		return s, errors.New("UFW: не удалось проверить адреса мастера")
	}
	for _, addr := range addrs {
		if n, ok := addr.(*net.IPNet); ok && n.IP.To4() == nil && n.IP.IsGlobalUnicast() && !n.IP.IsPrivate() {
			s.ipv6 = true
			break
		}
	}
	return s, nil
}

func (r rule) managed() (int, string, bool) {
	if !r.public || r.action != "ALLOW" || r.comment != tag && r.comment != legacy {
		return 0, "", false
	}
	port, proto, _ := strings.Cut(r.ports, "/")
	p, err := strconv.Atoi(port)
	return p, proto, err == nil && p >= 1 && p <= 65535 && port == strconv.Itoa(p) && (proto == "tcp" || proto == "udp")
}

func (s Snapshot) AutoPorts() []string {
	ports := []string{}
	for _, r := range s.rules {
		if _, _, ok := r.managed(); ok && r.comment == tag && !slices.Contains(ports, r.ports) {
			ports = append(ports, r.ports)
		}
	}
	return ports
}

func (s Snapshot) protected(port, sshPort int, proto string) bool {
	if proto != "tcp" {
		return false
	}
	if port == 22 || port == sshPort {
		return true
	}
	for _, r := range s.rules {
		if strings.HasPrefix(r.comment, "XKIT:ssh") && overlaps(r.ports, port, proto) {
			return true
		}
	}
	return false
}

func (s Snapshot) stale(r rule, needed map[int]string, sshPort int, cleanupLegacy bool) bool {
	p, proto, ok := r.managed()
	if !ok || s.protected(p, sshPort, proto) || proto == "tcp" && (p == 80 || p == 443) {
		return false
	}
	if r.comment == legacy {
		// При смене транспорта старый TCP закрываем сразу, не ждём перезапуска.
		return proto == "tcp" && p != 8443 && (needed[p] == "udp" || cleanupLegacy && needed[p] == "")
	}
	return needed[p] != Both && needed[p] != proto
}

// Сверяем весь список с планом непосредственно перед каждым удалением и
// проверяем единственное ожидаемое изменение после него. При дрейфе — стоп.
func (s *Snapshot) closeAuto(needed map[int]string, sshPort int, cleanupLegacy, onlyLegacy bool) error {
	var errs []error
	for i := len(s.rules) - 1; i >= 0; i-- {
		r := s.rules[i]
		if onlyLegacy && r.comment != legacy || !s.stale(r, needed, sshPort, cleanupLegacy) {
			continue
		}
		out, err := ufw("status", "numbered")
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		numbered, err := parse(out, true)
		if err != nil || !slices.Equal(s.rules, numbered.rules) {
			return errors.Join(append(errs, errors.New("UFW: список правил изменился, удаление остановлено"))...)
		}
		_, delErr := ufw("--force", "delete", strconv.Itoa(i+1))
		expected := s.rules
		if delErr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.ports, delErr))
		} else {
			expected = slices.Delete(expected, i, i+1)
		}
		after, err := Inspect()
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		if !slices.Equal(expected, after.rules) {
			return errors.Join(append(errs, fmt.Errorf("UFW: удаление %s не подтверждено, сверка остановлена", r.ports))...)
		}
		*s = after
	}
	return errors.Join(errs...)
}

func CleanupLegacy(needed map[int]string, sshPort int) error {
	rulesMu.Lock()
	defer rulesMu.Unlock()
	if sshPort < 1 || sshPort > 65535 {
		return errors.New("не определён SSH-порт")
	}
	s, err := Inspect()
	if err != nil {
		return err
	}
	return s.closeAuto(needed, sshPort, true, true)
}

func Sync(needed map[int]string, sshPort int) error {
	_, err := Reconcile(needed, sshPort, false)
	return err
}

// Reconcile не меняет политику, не включает UFW и не присваивает чужие ALLOW.
func Reconcile(needed map[int]string, sshPort int, cleanupLegacy bool) (Snapshot, error) {
	rulesMu.Lock()
	defer rulesMu.Unlock()
	if sshPort < 1 || sshPort > 65535 {
		return Snapshot{}, errors.New("не определён SSH-порт")
	}
	for p, v := range needed {
		if p < 1 || p > 65535 || v != "tcp" && v != "udp" && v != Both {
			return Snapshot{}, fmt.Errorf("неверный порт/протокол %d/%s", p, v)
		}
	}
	s, err := Inspect()
	if err != nil {
		return s, err
	}
	var errs []error
	for port, protocols := range needed {
		for _, proto := range strings.Split(protocols, ",") {
			if s.protected(port, sshPort, proto) {
				continue
			}
			fixable, _ := s.Check(port, proto)
			if !fixable {
				continue
			}
			key := pair(port, proto)
			_, allowErr := ufw("allow", key, "comment", tag)
			if allowErr != nil {
				errs = append(errs, allowErr)
			}
			after, err := Inspect()
			if err != nil {
				return after, errors.Join(append(errs, err)...)
			}
			before := slices.DeleteFunc(slices.Clone(after.rules), func(r rule) bool {
				_, _, ok := r.managed()
				return ok && r.ports == key && r.comment == tag
			})
			if !slices.Equal(before, s.rules) {
				return after, errors.Join(append(errs, errors.New("UFW: список правил изменился, сверка остановлена"))...)
			}
			s = after
		}
	}
	errs = append(errs, s.closeAuto(needed, sshPort, cleanupLegacy, false))
	for port, protocols := range needed {
		for _, proto := range strings.Split(protocols, ",") {
			if !s.protected(port, sshPort, proto) {
				_, err := s.Check(port, proto)
				errs = append(errs, err)
			}
		}
	}
	return s, errors.Join(errs...)
}
