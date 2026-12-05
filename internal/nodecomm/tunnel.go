// Package nodecomm — единый способ общения с нодами по SSH.
//
// Раньше SOCKS5-туннель был скопирован дважды (internal/bot/transport.go и
// internal/tgproxy/tunnel.go): одинаковые ssh-аргументы, одинаковая ожидалка
// порта, одинаковые баги (зомби-процесс, double Stop). Теперь одна реализация.
package nodecomm

import (
	"fmt"
	"net"
	"os/exec"
	"sync"
	"time"
)

// KnownHosts — файл known_hosts панели (общий для всех туннелей).
const KnownHosts = "/var/lib/xkit-panel/known_hosts"

// Tunnel — `ssh -D` SOCKS5 на ноду. Один процесс, один Wait, идемпотентный Stop.
type Tunnel struct {
	mu         sync.Mutex
	sshKey     string
	knownHosts string
	cmd        *exec.Cmd
	done       chan struct{} // закрывается, когда ssh завершился
	addr       string        // 127.0.0.1:port
	host       string
	stopOnce   sync.Once
}

// NewTunnel — sshKey путь к приватному ключу нод.
func NewTunnel(sshKey string) *Tunnel {
	return &Tunnel{sshKey: sshKey, knownHosts: KnownHosts}
}

// Start поднимает туннель на host (гасит предыдущий). Ждёт SOCKS-порт до 15с.
func (t *Tunnel) Start(host string) error {
	t.Stop()
	if _, err := exec.LookPath("ssh"); err != nil {
		return fmt.Errorf("ssh не найден: %w", err)
	}
	var lastErr error
	// Порт выбирается через Listen/Close — окно гонки; пара попыток его закрывает.
	for attempt := 0; attempt < 3; attempt++ {
		addr, err := freePort()
		if err != nil {
			return err
		}
		cmd := exec.Command("ssh",
			"-i", t.sshKey,
			"-o", "StrictHostKeyChecking=accept-new",
			"-o", "UserKnownHostsFile="+t.knownHosts,
			"-o", "LogLevel=ERROR",
			"-o", "ExitOnForwardFailure=yes",
			"-o", "ServerAliveInterval=15",
			"-o", "ServerAliveCountMax=3",
			"-o", "ConnectTimeout=12",
			"-N", "-D", addr, "root@"+host)
		if err := cmd.Start(); err != nil {
			return err
		}
		done := make(chan struct{})
		go func() {
			_ = cmd.Wait() // единственный Wait: без зомби и двойных вызовов
			close(done)
		}()
		if waitSocksPort(addr, done, 15*time.Second) {
			t.mu.Lock()
			t.cmd, t.done, t.addr, t.host = cmd, done, addr, host
			t.stopOnce = sync.Once{}
			t.mu.Unlock()
			return nil
		}
		_ = cmd.Process.Kill()
		<-done
		lastErr = fmt.Errorf("SOCKS-порт не поднялся (%s)", addr)
	}
	return lastErr
}

// Stop гасит туннель. Повторный вызов безопасен.
func (t *Tunnel) Stop() {
	t.mu.Lock()
	cmd, done := t.cmd, t.done
	t.cmd, t.done, t.addr, t.host = nil, nil, "", ""
	t.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second): // ssh не умер — не блокируем вызывающего
		}
	}
}

// SocksAddr — адрес SOCKS5 ("" если туннель не поднят).
func (t *Tunnel) SocksAddr() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.addr
}

// Host — нода текущего туннеля.
func (t *Tunnel) Host() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.host
}

// Alive — процесс ssh ещё работает (порт может быть уже мёртв — проверяйте пробой).
func (t *Tunnel) Alive() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cmd != nil && t.cmd.Process != nil
}

func freePort() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr, nil
}

func waitSocksPort(addr string, done <-chan struct{}, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return false // ssh умер раньше, чем поднял порт
		default:
		}
		c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return true
		}
		time.Sleep(500 * time.Millisecond)
	}
	return false
}