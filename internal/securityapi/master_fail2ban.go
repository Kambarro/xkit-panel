package securityapi

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

var masterSetup sync.Mutex

// SetupMasterFail2ban не присваивает существующие установки даже без jail.local.
func SetupMasterFail2ban(port string, manual bool) error {
	if !masterSetup.TryLock() {
		return errors.New("настройка Fail2ban уже идёт")
	}
	defer masterSetup.Unlock()
	return setupMasterFail2ban("/etc/fail2ban", port, manual)
}

func setupMasterFail2ban(dir, port string, manual bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	run := func(name string, args ...string) error {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s: %w", cmd.String(), err)
		}
		return nil
	}
	if manual {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
			return errors.New("не подтверждён сохранённый SSH-порт мастера")
		}
	}
	_, lookup := exec.LookPath("fail2ban-client")
	if lookup == nil {
		if !manual {
			return nil
		}
		if err := run("systemctl", "is-active", "--quiet", "fail2ban"); err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 3 {
				return err
			}
			if err := run("systemctl", "enable", "--now", "fail2ban"); err != nil {
				return err
			}
		}
	} else {
		if !errors.Is(lookup, exec.ErrNotFound) {
			return lookup
		}
		// Даже оставленный после удаления каталог может содержать политику владельца.
		if _, err := os.Lstat(dir); err == nil {
			if manual {
				return errors.New("найдена конфигурация Fail2ban без клиента; проверьте её вручную")
			}
			return nil
		} else if !os.IsNotExist(err) {
			return err
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return errors.New("неизвестен SSH-порт мастера")
		}
		if err := run("apt-get", "install", "-y", "-qq", "fail2ban"); err != nil {
			return err
		}
		// За время apt могла появиться сторонняя политика. Не перекрываем её drop-in.
		for _, pattern := range []string{"jail.local", "jail.d/*.local", "jail.d/*.conf"} {
			files, err := filepath.Glob(filepath.Join(dir, pattern))
			if err != nil {
				return err
			}
			for _, file := range files {
				if filepath.Base(file) != "defaults-debian.conf" {
					return errors.New("обнаружены настройки Fail2ban; проверьте jail sshd вручную")
				}
			}
		}
		path := filepath.Join(dir, "jail.d", "xkit-sshd.local")
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err != nil {
			return err
		}
		_, writeErr := fmt.Fprintf(f, `[sshd]
enabled = true
port = %d
backend = systemd
mode = aggressive
maxretry = 5
findtime = 10m
bantime = 5m
bantime.increment = true
bantime.factor = 12
`, n)
		if err := errors.Join(writeErr, f.Close()); err != nil {
			return errors.Join(err, os.Remove(path))
		}
		if err := run("fail2ban-client", "-t"); err != nil {
			return errors.Join(err, os.Remove(path))
		}
		if err := run("systemctl", "enable", "fail2ban"); err != nil {
			return err
		}
		// Пакет мог уже запустить службу. Не сбрасываем баны перезапуском.
		if run("systemctl", "is-active", "--quiet", "fail2ban") == nil {
			if err := run("fail2ban-client", "reload", "sshd"); err != nil {
				return err
			}
		} else if err := run("systemctl", "start", "fail2ban"); err != nil {
			return err
		}
	}
	// Type=simple: сокет может появиться чуть позже успешного systemctl.
	for i := 0; i < 10; i++ {
		if run("fail2ban-client", "status", "sshd") == nil {
			state := masterProtection(ctx, port)
			if !state.Protected {
				return errors.New(state.Detail)
			}
			return nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("jail sshd не активен; проверьте настройки Fail2ban вручную")
}
