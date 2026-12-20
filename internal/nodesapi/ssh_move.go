package nodesapi

import (
	"bufio"
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/securityapi"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

//go:embed ssh_move.py
var sshMoveProgram string

func sshSupervisor(legacy bool) string {
	if legacy {
		return securityapi.F2bMovePython + "\n" + sshMoveProgram
	}
	return sshMoveProgram
}

const panelHosts = "/var/lib/xkit-panel/known_hosts"

// Let OpenSSH match both literal and hashed host names. Reject ambiguous
// pins, markers and conflicting destination keys instead of learning a key.
func hostPin(ctx context.Context, file, name string) (string, error) {
	out, err := exec.CommandContext(ctx, "ssh-keygen", "-F", name, "-f", file).CombinedOutput()
	if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 1 && len(out) == 0 && ctx.Err() == nil {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var pin string
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		marker, _, pub, _, _, err := ssh.ParseKnownHosts([]byte(line))
		if err != nil || marker != "" {
			return "", fmt.Errorf("недопустимая запись known_hosts")
		}
		value := string(ssh.MarshalAuthorizedKey(pub))
		if pin != "" && pin != value {
			return "", fmt.Errorf("разные ключи для %s", name)
		}
		pin = value
	}
	return pin, nil
}

func persistHostPin(ctx context.Context, file, host string, port int, pin string) error {
	// Do not copy from a host entry replaced during the strict probe.
	if original, err := hostPin(ctx, file, host); err != nil || original != pin || pin == "" {
		return fmt.Errorf("исходный ключ SSH изменился или недоступен")
	}
	name := fmt.Sprintf("[%s]:%d", host, port)
	current, err := hostPin(ctx, file, name)
	if err != nil {
		return err
	}
	if current == "" {
		f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		if _, err = f.WriteString("\n" + knownhosts.HashHostname(name) + " " + pin); err != nil {
			return err
		}
		if err = f.Sync(); err != nil {
			return err
		}
		current, err = hostPin(ctx, file, name)
	}
	if err != nil || current != pin {
		return fmt.Errorf("не подтверждён исходный ключ для %s", name)
	}
	return nil
}

func shouldMoveSSH(mode string, port int, key string) bool {
	return mode != "" && port == 22 && key != ""
}

func sshEndpoints(raw string, port int) (string, string, bool) {
	src, dst := installationPeers(raw)
	line, _, _ := strings.Cut(raw, "\n")
	f := strings.Fields(line)
	if src == "" || f[3] != strconv.Itoa(port) {
		return "", "", false
	}
	p, e := strconv.ParseUint(f[1], 10, 16)
	return src, dst.String(), e == nil && p > 0
}

type sshPortDB interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// The control connection stays on 22. Each probe must establish a new
// connection with the original host key and the supplied client key only.
// Port zero means no safe continuation (including a lost rollback reply).
func moveNodeSSH(db sshPortDB, id, user, host, key, raw string, next int, file string, probeTimeout time.Duration) (port int, result error) {
	return moveNodeSSHPinned(db, id, user, host, key, raw, next, file, probeTimeout, "")
}

// Keep the verified endpoint throughout a legacy migration, even if DNS rotates.
func moveNodeSSHPinned(db sshPortDB, id, user, host, key, raw string, next int, file string, probeTimeout time.Duration, endpoint string) (port int, result error) {
	src, dst, ok := sshEndpoints(raw, 22)
	if !ok || key == "" || next < 10000 || IsReservedSSHPort(next) {
		return 22, fmt.Errorf("не подтверждены адреса, ключ или порт")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	alias := strings.ToLower(host)
	ssh := func(ctx context.Context, port int, script string, original bool) *exec.Cmd {
		args := []string{
			"-F", "/dev/null", "-p", strconv.Itoa(port), "-o", "StrictHostKeyChecking=yes",
			"-o", "UserKnownHostsFile=" + file, "-o", "IdentitiesOnly=yes", "-o", "GlobalKnownHostsFile=none", "-o", "UpdateHostKeys=no",
			// Prevent default ~/.ssh identities even when -i points to a missing file.
			"-o", "IdentityFile=none", "-o", "IdentityAgent=none",
			"-o", "PreferredAuthentications=publickey", "-o", "BatchMode=yes", "-o", "ControlPath=none",
			"-o", "ConnectTimeout=10"}
		if endpoint != "" {
			args = append(args, "-o", "HostName="+endpoint)
		}
		if original {
			args = append(args, "-o", "HostKeyAlias="+alias)
		} else if endpoint != "" {
			args = append(args, "-o", "HostKeyAlias="+nodeHostAlias(host, port))
		}
		return exec.CommandContext(ctx, "ssh", append(args, "-i", key, "--", user+"@"+host, script)...)
	}
	probe := func(parent context.Context, port int, original bool) bool {
		probeCtx, stop := context.WithTimeout(parent, probeTimeout)
		defer stop()
		cmd := ssh(probeCtx, port, `echo "$SSH_CONNECTION"`, original)
		cmd.WaitDelay = time.Second
		out, err := cmd.Output()
		from, to, valid := sshEndpoints(string(out), port)
		return err == nil && valid && from == src && to == dst
	}
	// An independent supervisor still runs its compensation on SSH EOF/timeout.
	legacy := endpoint != ""
	script := fmt.Sprintf(`systemd-run --quiet --pipe --wait --setenv="SSH_CONNECTION=$SSH_CONNECTION" python3 -I -c '%s' %s %s %d`, strings.ReplaceAll(sshSupervisor(legacy), "'", `'\''`), src, dst, next)
	if legacy {
		script += " legacy"
	}
	cmd := ssh(ctx, 22, script, true)
	in, err := cmd.StdinPipe()
	if err != nil {
		return 22, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return 22, err
	}
	if err = cmd.Start(); err != nil {
		in.Close()
		return 22, err
	}
	unchanged := false
	defer func() {
		in.Close()
		if e := cmd.Wait(); e != nil && port != 0 {
			port = 0
			result = fmt.Errorf("завершение SSH не подтверждено (%v); проверьте sshd на 22 и %d", e, next)
		}
		// Derive the panel warning locally: even the first reply can be lost
		// after UFW saves the rule. A confirmed abort cannot undo that rule.
		if legacy && port == 0 {
			result = fmt.Errorf("%w; проверьте защиту Fail2ban на 22 и %d", result, next)
		}
		if result != nil && (!unchanged || port == 0) {
			result = fmt.Errorf("%w; вручную проверьте правило UFW allow from %s to %s port %d proto tcp (если добавлено, автоматически не удаляется)", result, src, dst, next)
		}
	}()
	lines := bufio.NewScanner(out)
	exchange := func(send, want string) bool {
		if _, err := fmt.Fprintln(in, send); err != nil {
			return false
		}
		return lines.Scan() && lines.Text() == want
	}
	abort := func(reason error) (int, error) {
		if !exchange("abort", "done") {
			return 0, fmt.Errorf("%w; откат sshd не подтверждён, проверьте 22 и %d", reason, next)
		}
		return 22, reason
	}
	dual, single := "dual", "single"
	if legacy {
		dual, single = fmt.Sprintf("protected-dual %d", next), fmt.Sprintf("protected-single %d", next)
	}
	if !lines.Scan() || lines.Text() != dual {
		if legacy && lines.Text() == "fail2ban" {
			unchanged = true
			return 22, fmt.Errorf("переход отменён: проверьте Fail2ban, настройки и активное действие jail sshd на 22")
		}
		if lines.Text() == "unchanged" {
			unchanged = true
			return 22, fmt.Errorf("проверка sshd не разрешила смену порта")
		}
		return 0, fmt.Errorf("подготовка SSH не подтверждена; проверьте sshd на 22 и %d", next)
	}
	deadline, _ := ctx.Deadline()
	// Leave room for single -> recover -> old probe -> DB rollback.
	if time.Until(deadline) < 90*time.Second {
		return abort(fmt.Errorf("недостаточно времени на восстановление SSH"))
	}
	pinCtx, stopPin := context.WithTimeout(ctx, 25*time.Second)
	defer stopPin()
	pin, err := hostPin(pinCtx, file, alias)
	if err != nil || pin == "" || !probe(pinCtx, next, true) {
		return abort(fmt.Errorf("не подтверждён исходный ключ SSH на %d", next))
	}
	if err = persistHostPin(pinCtx, file, alias, next, pin); err != nil {
		return abort(err)
	}
	if !exchange("saving", "armed") {
		if legacy && lines.Text() == "fail2ban" {
			return 22, fmt.Errorf("Fail2ban на %d не подтверждён; смена порта отменена", next)
		}
		return 0, fmt.Errorf("не подтверждена готовность SSH, проверьте 22 и %d", next)
	}
	// From 'armed' until 'commit' a lost reply must preserve BOTH ports:
	// neither participant can infer the outcome of the other's write.
	save := func(from, to int) (int, bool) {
		dbctx, stop := context.WithTimeout(ctx, 5*time.Second)
		res, err := db.ExecContext(dbctx, `UPDATE nodes SET ssh_port=? WHERE id=? AND host=? AND ssh_port=?`, to, id, host, from)
		stop()
		var count int64
		if err == nil {
			count, err = res.RowsAffected()
		}
		// A timed-out write may have committed. Reconcile independently in
		// either direction; never retry the write or assume its old value.
		for range 2 {
			var saved int
			readCtx, cancelRead := context.WithTimeout(ctx, 3*time.Second)
			e := db.QueryRowContext(readCtx, `SELECT ssh_port FROM nodes WHERE id=? AND host=?`, id, host).Scan(&saved)
			cancelRead()
			if e == nil {
				return saved, err == nil && count == 1 && saved == to
			}
		}
		return 0, false
	}
	saved, ok := save(22, next)
	if !ok {
		if saved == 22 {
			return abort(fmt.Errorf("БД не приняла SSH-порт %d", next))
		}
		return 0, fmt.Errorf("не подтверждена запись SSH-порта; проверьте БД, 22 и %d", next)
	}
	ready := exchange("finish", single)
	if ready && time.Until(deadline) > 50*time.Second && probe(ctx, next, false) {
		if exchange("commit", "done") {
			return next, nil
		}
		// A missing acknowledgement is not proof that commit was refused.
		if !legacy || lines.Text() != "fail2ban" {
			return 0, fmt.Errorf("фиксация SSH не подтверждена; проверьте БД и sshd на 22 и %d", next)
		}
		ready = false
	}
	if (ready || legacy) && exchange("recover", "restored-dual") && probe(ctx, 22, true) {
		// Roll back the DB only after independently proving the old path again.
		if saved, _ = save(next, 22); saved == 22 {
			if !ready {
				return abort(fmt.Errorf("Fail2ban на %d не подтверждён; БД: 22", next))
			}
			return abort(fmt.Errorf("финальная проверка SSH не прошла; БД: 22"))
		}
		return 0, fmt.Errorf("откат БД не подтверждён; проверьте БД, 22 и %d", next)
	}
	return 0, fmt.Errorf("окончание перехода SSH не подтверждено; проверьте БД и sshd на 22 и %d", next)
}
