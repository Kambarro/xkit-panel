package securityapi

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

func masterJailBody(port string) string {
	return fmt.Sprintf(`[sshd]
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
}
func jailOwned(path, witness, body string) bool {
	a, e := os.Lstat(path)
	b, x := os.Lstat(witness)
	if e != nil || x != nil || !a.Mode().IsRegular() || !b.Mode().IsRegular() || !os.SameFile(a, b) {
		return false
	}
	data, e := os.ReadFile(path)
	return e == nil && string(data) == body
}
func jailWitness(id string) string {
	raw, e := hex.DecodeString(id)
	if e != nil || len(raw) != 12 {
		return ""
	}
	return filepath.Join(masterFail2banDir, "jail.d", ".xkit-ssh-"+id)
}

// The only policy that can be reverted is the one created from scratch by
// this bootstrap. An already installed Fail2ban is strictly read-only.
func BootstrapSSHGuard(ports, id string) error {
	witness := jailWitness(id)
	if witness == "" || !masterSetup.TryLock() {
		return errors.New("не подтверждена операция SSH")
	}
	defer masterSetup.Unlock()
	return setupWithReceipt(masterFail2banDir, ports, false, witness)
}
func FinishSSHGuard(ctx context.Context, ports, id string, rollback bool) error {
	witness := jailWitness(id)
	if witness == "" {
		return errors.New("неизвестная операция SSH")
	}
	if _, e := os.Lstat(witness); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	path := filepath.Join(masterFail2banDir, "jail.d", "xkit-sshd.local")
	body := masterJailBody(ports)
	conflict := errors.New("проверьте порты jail sshd вручную: действующие блокировки не сброшены")
	if !jailOwned(path, witness, body) {
		return conflict
	}
	if !rollback {
		return os.Remove(witness)
	}
	// Keep protection of the original listener. Never restart Fail2ban or flush
	// active bans to force an otherwise unsafe port-policy rollback.
	ctx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	state := inspectMasterAt(ctx, "22", "", "")
	if !state.Running || !state.PortMatch || state.CurrentlyBanned != 0 || len(state.Banned) != 0 || state.report.NFT != "pending" || state.RepairBlock != "f2b_pending" {
		return conflict
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".xkit-restore-*")
	if e != nil {
		return e
	}
	_, e = f.WriteString(masterJailBody("22"))
	if e = errors.Join(e, f.Sync(), f.Close()); e != nil {
		return e
	}
	swap := func() error {
		return unix.Renameat2(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, path, unix.RENAME_EXCHANGE)
	}
	if !jailOwned(path, witness, body) || swap() != nil {
		return conflict
	}
	if !jailOwned(f.Name(), witness, body) {
		return errors.Join(conflict, swap())
	}
	if fail2banRun(ctx, "-t") != nil || fail2banRun(ctx, "reload", "sshd") != nil || verifyMasterSetup(ctx, "22") != nil {
		return conflict
	}
	if !jailOwned(f.Name(), witness, body) {
		return conflict
	}
	return errors.Join(os.Remove(f.Name()), os.Remove(witness))
}
