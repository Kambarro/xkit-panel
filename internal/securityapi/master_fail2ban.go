package securityapi

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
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
	return setupMasterFail2ban(masterFail2banDir, port, manual)
}

func setupMasterFail2ban(dir, port string, manual bool) error {
	primary, fallback := strings.CutSuffix(port, ",22")
	n, err := strconv.ParseUint(primary, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != primary || fallback && (manual || n == 22) {
		return errors.New("не подтверждён сохранённый SSH-порт мастера")
	}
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
	_, lookup := exec.LookPath("fail2ban-client")
	if lookup == nil {
		if !manual {
			return verifyMasterSetup(ctx, port)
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
			return errors.New("найдена конфигурация Fail2ban без клиента; проверьте её вручную")
		} else if !os.IsNotExist(err) {
			return err
		}
		if err := runFail2banInstall(ctx, "install_fresh(sys.argv[1])", dir); err != nil {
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
port = %s
backend = systemd
mode = aggressive
maxretry = 5
findtime = 10m
bantime = 5m
bantime.increment = true
bantime.factor = 12
`, port)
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
			return verifyMasterSetup(ctx, port)
		}
		time.Sleep(250 * time.Millisecond)
	}
	return errors.New("jail sshd не активен; проверьте настройки Fail2ban вручную")
}

func verifyMasterSetup(ctx context.Context, port string) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	primary, fallback := strings.CutSuffix(port, ",22")
	var actions []Fail2banAction
	var mismatch string
	confirmed := 0
	for attempt := 0; attempt < 6; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(200 * time.Millisecond):
			}
		}
		s := inspectMasterAt(ctx, primary, "", "")
		state := s.bootstrapState()
		if !state.Running || !state.Enabled || !state.PortMatch || state.RepairBlock == "f2b_check" {
			return errors.New(state.Detail)
		}
		if (fallback && (len(state.Actions) != 1 || state.Actions[0].Port != port)) || (s.report.Fallback && !s.report.actionState(22).PortMatch) {
			return errors.New("не подтверждено действие sshd для обоих SSH-портов")
		}
		if actions != nil && !slices.Equal(actions, state.Actions) {
			return errors.New("изменилось действие sshd")
		}
		actions = state.Actions
		// Между status и чтением nft бан мог добавиться или истечь.
		switch s.report.NFT {
		case "":
			if !state.Protected || slices.ContainsFunc(actions, func(a Fail2banAction) bool { return a.Name == "nftables" || strings.HasPrefix(a.Name, "nftables-") }) {
				return errors.New("не подтверждено действие sshd")
			}
			return nil
		case "verified", "pending":
			if !state.Protected || !state.matchesBans(s.report.Members) {
				return errors.New("не подтверждены баны sshd")
			}
			confirmed++
			if confirmed == 2 {
				return runFail2banInstall(ctx, "require_nft()")
			}
		case "bans", "absent":
			if s.report.NFT == "bans" && s.report.BanFamily == "" || !state.matchesBans(state.Banned) || s.report.actionState(s.SSHPort).RepairBlock != "" {
				return errors.New(state.Detail)
			}
			confirmed = 0
			mismatch = state.Detail
		default:
			return errors.New(state.Detail)
		}
	}
	return errors.New(mismatch)
}
