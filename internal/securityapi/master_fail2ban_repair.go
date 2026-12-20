package securityapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
	"golang.org/x/sys/unix"
)

// RepairMasterFail2ban меняет только порты действующего jail sshd.
func RepairMasterFail2ban(st *store.Store) error {
	if !masterSetup.TryLock() {
		return errors.New("настройка Fail2ban уже идёт")
	}
	defer masterSetup.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 33*time.Second)
	defer cancel()
	// Любой замеченный бан обязателен и при следующей сверке, и при откате.
	bans := make(map[string]bool)
	inspect := func(ctx context.Context, candidate string) (masterInspection, bool) {
		s := inspectMaster(ctx, st, candidate)
		active := make(map[string]bool, len(s.Banned))
		for _, ip := range s.Banned {
			bans[ip], active[ip] = true, true
		}
		preserved := len(active) == len(bans) && len(active) == s.CurrentlyBanned
		// При drift статус ещё не проверяет элементы nft до замены правила.
		if s.report.NFT == "drift" {
			for _, ip := range s.report.Members {
				delete(active, ip)
			}
			preserved = preserved && len(active) == 0
		}
		return s, preserved
	}
	before, preserved := inspect(ctx, "")
	if !preserved || !before.Repairable {
		return errors.New(before.Detail + "; безопасное исправление не подтверждено")
	}
	ports := strconv.Itoa(before.SSHPort)
	if before.report.Fallback {
		ports += ",22"
	}
	jailDir := filepath.Join(masterFail2banDir, "jail.d")
	backup, err := os.MkdirTemp(jailDir, ".xkit-f2b-backup-")
	if err != nil {
		return err
	}
	for name, body := range before.report.Policy {
		if err := os.WriteFile(filepath.Join(backup, name), []byte(body), 0600); err != nil {
			return err
		}
	}
	// Публикуем готовый файл без замены чужого drop-in даже при гонке.
	path := filepath.Join(jailDir, "zz-xkit-sshd-ports.local")
	body := "[sshd]\nport = " + ports + "\n"
	candidate := filepath.Join(backup, "candidate")
	if err := os.WriteFile(candidate, []byte(body), 0600); err != nil {
		return err
	}
	defer os.Remove(candidate)
	same := func(name string) bool {
		a, e := os.Lstat(name)
		b, f := os.Lstat(candidate)
		if e != nil || f != nil || !os.SameFile(a, b) || !a.Mode().IsRegular() {
			return false
		}
		content, e := os.ReadFile(candidate)
		return e == nil && string(content) == body
	}
	if err := os.Link(candidate, path); err != nil {
		return err
	}
	reloading, nftAttempted := false, false
	changeRule := func(parent context.Context, undo bool) error {
		ctx, cancel := context.WithTimeout(parent, 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-c", masterNFTPython+"\nreplace_ports()", ports, strconv.FormatBool(undo))
		cmd.Stdin = bytes.NewReader(before.report.Target)
		cmd.WaitDelay = 250 * time.Millisecond
		return cmd.Run()
	}
	rollback := func(cause error) error {
		// Истёкший таймаут применения не должен лишать нас возможности отката.
		undo, cancel := context.WithTimeout(context.Background(), 22*time.Second)
		defer cancel()
		failed := func(reason error) error {
			return fmt.Errorf("%w; откат не подтверждён: %v; проверьте jail sshd вручную (копия: %s)", cause, reason, backup)
		}
		if err := withdrawMasterDropIn(path, backup, same); err != nil {
			return failed(err)
		}
		if nftAttempted {
			if err := changeRule(undo, true); err != nil {
				return failed(err)
			}
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return failed(errors.New("не подтверждено отсутствие drop-in"))
		}
		if err := fail2banRun(undo, "-t"); err != nil {
			return failed(err)
		}
		if reloading {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				return failed(errors.New("не подтверждено отсутствие drop-in"))
			}
			if err := fail2banRun(undo, "reload", "sshd"); err != nil {
				return failed(err)
			}
		}
		restored, preserved := inspect(undo, "")
		if !preserved || !before.matches(restored, before.Actions[0].Port) {
			return failed(errors.New("исходная политика, действие или баны не подтверждены"))
		}
		return fmt.Errorf("%w; откат проверен", cause)
	}
	if err := fail2banRun(ctx, "-t"); err != nil {
		return rollback(err)
	}
	current, preserved := inspect(ctx, body)
	if !preserved || !same(path) || !before.matches(current, before.Actions[0].Port) {
		return rollback(errors.New("во время проверки изменилась политика Fail2ban или состояние SSH"))
	}
	reloading = true
	if err := fail2banRun(ctx, "reload", "sshd"); err != nil {
		return rollback(err)
	}
	after, preserved := inspect(ctx, body)
	// Fail2ban 1.1 может обновить порт действия, оставив в ядре прежнее правило.
	if preserved && same(path) && after.report.NFT == "drift" && before.report.NFT == "verified" && len(before.report.Target) > 0 &&
		bytes.Equal(before.report.Target, after.report.Target) && before.sameJail(after, ports) {
		if err := os.WriteFile(filepath.Join(backup, "nft.json"), before.report.Target, 0600); err != nil {
			return rollback(err)
		}
		nftAttempted = true
		if err := changeRule(ctx, false); err != nil {
			return rollback(errors.New("правило nftables изменено или не соответствует штатному sshd"))
		}
		after, preserved = inspect(ctx, body)
	}
	if !preserved || !same(path) || !before.matches(after, ports) {
		return rollback(errors.New("после reload не подтверждены порты sshd, правила nftables или сохранение банов"))
	}
	return nil
}

// Проверяем перемещённый объект, а не изменяемое имя в jail.d.
func withdrawMasterDropIn(path, backup string, same func(string) bool) error {
	dir, err := os.MkdirTemp(backup, "rollback-")
	if err != nil {
		return err
	}
	defer os.Remove(dir) // При конфликте оставляем объект в копии.
	moved := filepath.Join(dir, filepath.Base(path))
	if err := os.Rename(path, moved); err != nil {
		return err
	}
	if !same(moved) {
		if err := unix.Renameat2(unix.AT_FDCWD, moved, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE); err != nil {
			return fmt.Errorf("чужой drop-in сохранён в %s: %w", moved, err)
		}
		return errors.New("drop-in изменён извне")
	}
	return os.Remove(moved)
}

func (before masterInspection) sameJail(after masterInspection, ports string) bool {
	if !after.Running || !after.Enabled || !after.report.Listener || before.SSHPort != after.SSHPort ||
		!slices.Equal(before.report.SocketIDs, after.report.SocketIDs) ||
		before.report.Fallback != after.report.Fallback || !maps.Equal(before.report.Policy, after.report.Policy) ||
		len(after.Actions) != 1 || after.Actions[0] != (Fail2banAction{before.Actions[0].Name, ports, true}) {
		return false
	}
	return after.CurrentlyBanned == len(after.Banned)
}

func (before masterInspection) matches(after masterInspection, ports string) bool {
	if !before.sameJail(after, ports) {
		return false
	}
	if ports == before.Actions[0].Port {
		return after.Repairable && before.report.NFT == after.report.NFT
	}
	return after.Protected || (before.report.NFT == "pending" && after.report.NFT == "pending" && after.CurrentlyBanned == 0 && len(after.Banned) == 0)
}

func fail2banRun(parent context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "fail2ban-client", args...)
	cmd.WaitDelay = 250 * time.Millisecond
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("fail2ban-client %s: %w", args[0], err)
	}
	return nil
}
