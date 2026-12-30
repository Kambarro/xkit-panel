package masterssh

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/securityapi"
)

//go:embed ufw.py
var firewallScript string

func host() *manager {
	// Session start time, transaction deadline and proof use the same boot clock.
	m := &manager{dir: guardDir, portPath: "/var/lib/xkit-panel/ssh_port", now: func() time.Time { return time.Unix(0, bootNanos()) }, lease: 2 * time.Minute,
		listeners: ListenerPair, proof: VerifyNewSession, start: startWatch, fire: firewallOperation,
		beforeListen: securityapi.CheckSSHBeforeListen,
		boot: func() string {
			b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
			return strings.TrimSpace(string(b))
		}}
	m.restore = func(r *record) error {
		if e := m.restoreSSH(r); e != nil {
			return e
		}
		return securityapi.FinishSSHGuard(context.Background(), strconv.Itoa(r.Port)+",22", r.ID, true)
	}
	m.check = func(ctx context.Context, p int, peer string) error {
		r, e := m.load()
		if e != nil {
			return e
		}
		if r.active() {
			if e = watchActive(r.ID); e != nil {
				return e
			}
			if r.Mode == "fresh" {
				if orig, e := m.originalConfig(cfgPath, r); e != nil || orig {
					return errChanged
				}
			}
		}
		return securityapi.CheckSSHChange(ctx, p, peer)
	}
	return m
}

// The old command has no owner receipt. Never use it inside a transaction.
func Bootstrap(ports string) error {
	m := host()
	r, e := m.load()
	if e != nil {
		return e
	}
	if r.Phase == "" || r.Phase == reverted {
		return securityapi.SetupMasterFail2ban(ports, false)
	}
	return errChanged
}

// Only a clean installation may acquire the missing nft CLI. Do not repair
// another jail implicitly, and never start nftables.service over UFW.
func prepareNFT(ctx context.Context) error {
	if _, err := exec.LookPath("nft"); err == nil {
		return nil
	} else if !errors.Is(err, exec.ErrNotFound) {
		return err
	}
	if _, e := os.Lstat("/etc/fail2ban"); !os.IsNotExist(e) {
		return errors.New("не найден nft; проверьте действующую установку Fail2ban вручную")
	}
	if _, err := exec.LookPath("fail2ban-client"); !errors.Is(err, exec.ErrNotFound) {
		return errors.New("не найден nft; проверьте Fail2ban вручную")
	}
	ctx, stop := context.WithTimeout(ctx, 3*time.Minute)
	defer stop()
	return securityapi.EnsureFail2banNFT(ctx)
}

// Send the private rule snapshot on stdin, not argv, and never relay UFW
// diagnostics containing addresses and rules to a shared web report.
func firewallOperation(parent context.Context, op string, r *record) (policy, error) {
	var out policy
	if op == "rollback" && !responds22() {
		return out, errRollback
	}
	payload, e := json.Marshal(struct {
		Op       string          `json:"op"`
		Mode     string          `json:"mode"`
		Owner    string          `json:"owner"`
		Port     int             `json:"port"`
		Peer     string          `json:"peer"`
		Snapshot json.RawMessage `json:"snapshot"`
	}{op, r.Mode, r.ID, r.Port, r.Peer, r.Snapshot})
	if e != nil {
		return out, errChanged
	}
	// Do not kill an in-flight write when HTTP disconnects. The next guard
	// observes cancellation and performs rollback with a separate budget.
	if parent.Err() != nil {
		return out, parent.Err()
	}
	if op != "inspect" {
		parent = context.WithoutCancel(parent)
	}
	ctx, cancel := context.WithTimeout(parent, 35*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", firewallScript)
	c.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	c.Stdin = bytes.NewReader(payload)
	c.WaitDelay = time.Second
	// Linux ties Pdeathsig to the creating thread; keep it alive through Wait.
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	raw, e := c.Output()
	var status *exec.ExitError
	if op == "rollback" && errors.As(e, &status) && status.ExitCode() == 75 {
		return policy{}, syscall.EBUSY
	}
	if e != nil || len(raw) > 3<<20 || json.Unmarshal(raw, &out) != nil || out.Kind == "" {
		return policy{}, errors.New("не подтверждены действующие правила SSH в UFW; проверьте обе семьи адресов и пользовательские ограничения")
	}
	return out, nil
}
