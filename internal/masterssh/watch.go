package masterssh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/util"
	"strconv"
)

const (
	guardDir    = "/var/lib/xkit-ssh"
	guardBinary = guardDir + "/xkit-panel"
	cfgPath     = "/etc/ssh/sshd_config"
	unitDir     = "/etc/systemd/system"
)

func serviceName(id string) string { return "xkit-ssh-guard-" + id + ".service" }
func serviceBody(id string) string {
	if !validID(id) {
		return ""
	}
	// A transient timer alone is lost on reboot. This unit is enabled only for
	// the pending operation and never takes its instructions from a restored DB.
	return `[Unit]
Description=XKIT temporary SSH rollback guard
After=ufw.service ssh.socket sshd.socket ssh.service sshd.service
[Service]
Type=exec
ExecStart=` + guardBinary + ` ssh-watch ` + id + `
Restart=on-failure
RestartSec=3s
UMask=0077
[Install]
WantedBy=multi-user.target
`
}
func systemctl(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	c.WaitDelay = time.Second
	if e := c.Run(); e != nil {
		return errors.New("systemd не подтвердил операцию SSH")
	}
	return nil
}
func watchActive(id string) error {
	if !validID(id) {
		return errChanged
	}
	name := serviceName(id)
	if e := systemctl("is-enabled", "--quiet", name); e != nil {
		return e
	}
	return systemctl("is-active", "--quiet", name)
}
func startWatch(id string) error {
	body := serviceBody(id)
	if body == "" {
		return errChanged
	}
	if e := util.CopyFileAtomic("/proc/self/exe", guardBinary, 0700); e != nil {
		return e
	}
	path := filepath.Join(unitDir, serviceName(id))
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.WriteString(body)
	if e = errors.Join(e, f.Sync(), f.Close()); e != nil {
		return e
	}
	if e = systemctl("daemon-reload"); e == nil {
		e = systemctl("enable", "--now", serviceName(id))
	}
	if e == nil {
		e = watchActive(id)
	}
	if e != nil {
		retireWatch(id)
	}
	return e
}
func retireWatch(id string) {
	if !validID(id) {
		return
	}
	path := filepath.Join(unitDir, serviceName(id))
	body, err := os.ReadFile(path)
	if err != nil || string(body) != serviceBody(id) {
		return
	}
	if systemctl("disable", serviceName(id)) == nil {
		if body, e := os.ReadFile(path); e == nil && string(body) == serviceBody(id) {
			_ = os.Remove(path)
			_ = systemctl("daemon-reload")
		}
	}
}
func (m *manager) tick(id string) (bool, error) {
	// The hot path only reads an atomic snapshot. An expired operation is
	// rechecked under lock so an old guard cannot undo a newer change.
	if r, e := m.load(); e == nil && r.ID == id && r.active() && !m.expired(r) {
		return false, nil
	}
	unlock, e := m.lock()
	if errors.Is(e, syscall.EWOULDBLOCK) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	defer unlock()
	r, e := m.load()
	if e != nil {
		return false, e
	}
	if r.ID != id || !r.active() {
		return true, nil
	}
	if !m.expired(r) {
		return false, nil
	}
	e = m.undo(r, nil)
	if errors.Is(e, syscall.EBUSY) {
		return false, nil
	}
	return true, e
}
func (m *manager) watch(id string) error {
	if !validID(id) {
		return errChanged
	}
	for {
		done, e := m.tick(id)
		if e != nil {
			return e
		}
		if done {
			break
		}
		time.Sleep(time.Second)
	}
	retireWatch(id)
	// A new operation can start while systemd retires the previous unit.
	unlock, e := m.lock()
	if e != nil {
		return e
	}
	defer unlock()
	r, e := m.load()
	if e != nil {
		return e
	}
	if r.ID == id && r.Mode == "fresh" && r.Phase == finished {
		_ = securityapi.FinishSSHGuard(context.Background(), strconv.Itoa(r.Port)+",22", r.ID, false)
	}
	// A killed arm can leave no journal or the previous rolled-back receipt.
	if r.Phase == "" || r.Phase == reverted || r.ID == id && r.Phase == finished {
		current, err := os.Lstat(guardBinary)
		self, x := os.Stat("/proc/self/exe")
		if err == nil && x == nil && os.SameFile(current, self) {
			_ = os.Remove(guardBinary)
		}
	}
	return nil
}
func digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func configBytes(path string) ([]byte, error) {
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Size() > 1<<20 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errChanged
	}
	return os.ReadFile(path)
}
func (m *manager) keepConfig(cfg, backup, candidate string, r *record) error {
	if !validStage(cfg, candidate) || backup != filepath.Join(filepath.Dir(candidate), "original") {
		return errChanged
	}
	orig, e := configBytes(cfg)
	if e != nil {
		return e
	}
	saved, e := configBytes(backup)
	if e != nil || !bytes.Equal(orig, saved) {
		return errChanged
	}
	next, e := configBytes(candidate)
	if e != nil {
		return e
	}
	prefix := fmt.Sprintf("Port %d\n", r.Port)
	if string(next) != prefix+string(orig) && string(next) != prefix+"Port 22\n"+string(orig) {
		return errChanged
	}
	r.Original = digest(orig)
	r.Candidate = digest(next)
	if e = os.Mkdir(m.dir, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	if e = privateDir(m.dir); e != nil {
		return e
	}
	// Preserve ownership, permissions and ACLs for an exact rollback.
	return configCommand(context.Background(), "/bin/cp", "-pT", "--remove-destination", "--", backup, filepath.Join(m.dir, "sshd.before"))
}

func validStage(cfg, candidate string) bool {
	stage := filepath.Dir(candidate)
	return filepath.Dir(stage) == filepath.Dir(cfg) && strings.HasPrefix(stage, cfg+".xkit.") &&
		len(stage) == len(cfg+".xkit.XXXXXX") && candidate == filepath.Join(stage, "candidate") && privateDir(stage) == nil
}

// The watchdog takes the same lock as continueFresh, including during reload.
func (m *manager) listen(ctx context.Context, r *record, candidate string) error {
	if r.ConfigStarted || !validStage(cfgPath, candidate) || sshUnitAction(r.Unit) == "" {
		return errChanged
	}
	if b, e := configBytes(candidate); e != nil || digest(b) != r.Candidate {
		return errChanged
	}
	if e := configCommand(ctx, "/usr/sbin/sshd", "-t", "-f", candidate); e != nil {
		return e
	}
	if !portUnused(r.Port) {
		return errChanged
	}
	if e := m.beforeListen(ctx, r.Port, r.Peer); e != nil {
		return e
	}
	ready := func() bool {
		if !portUnused(r.Port) || !validStage(cfgPath, candidate) {
			return false
		}
		old, e := m.originalConfig(cfgPath, r)
		b, err := configBytes(candidate)
		return e == nil && old && err == nil && digest(b) == r.Candidate && !m.expired(r) && ctx.Err() == nil
	}
	if !ready() {
		return errChanged
	}
	// The guard must assume Rename succeeded even if we die before it returns.
	started := *r
	started.ConfigStarted = true
	if e := m.save(&started); e != nil {
		return e
	}
	if !ready() {
		return errChanged
	}
	if e := os.Rename(candidate, cfgPath); e != nil {
		return e
	}
	r.ConfigStarted = true
	if old, e := m.originalConfig(cfgPath, r); e != nil || old || m.expired(r) || ctx.Err() != nil {
		return errChanged
	}
	if e := reloadSSH(r.Unit); e != nil {
		return e
	}
	if e := systemctl("is-active", "--quiet", r.Unit); e != nil {
		return e
	}
	return watchActive(r.ID)
}

func configCommand(parent context.Context, path string, args ...string) error {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, path, args...).Run()
}
func (m *manager) originalConfig(cfg string, r *record) (bool, error) {
	saved, e := configBytes(filepath.Join(m.dir, "sshd.before"))
	if e != nil || digest(saved) != r.Original {
		return false, errChanged
	}
	current, e := configBytes(cfg)
	if e != nil {
		return false, e
	}
	switch digest(current) {
	case r.Original:
		return true, nil
	case r.Candidate:
		return false, nil
	}
	return false, errChanged
}
func sshUnitAction(unit string) string {
	switch unit {
	case "ssh.socket", "sshd.socket":
		return "restart"
	case "ssh.service", "sshd.service":
		return "reload"
	}
	return ""
}
func responds22() bool {
	return responds22At("127.0.0.1") || responds22At("::1")
}
func responds22At(host string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/ssh-keyscan", "-T", "3", "-p", "22", host)
	cmd.WaitDelay = time.Second
	b, e := cmd.Output()
	return e == nil && len(bytes.Fields(b)) >= 3
}
func portUnused(port int) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/ss", "-H", "-ltn", "sport = :"+strconv.Itoa(port))
	cmd.WaitDelay = time.Second
	out, e := cmd.Output()
	return e == nil && len(out) == 0
}

// Includes can change independently of the saved main file. Match the same
// wildcard-only listener set as the live probe before loading the backup.
func restoreConfigOK(path, required string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/sshd", "-T", "-f", path)
	cmd.WaitDelay = time.Second
	out, e := cmd.Output()
	if e != nil {
		return false
	}
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(string(out), "\n") {
		switch line {
		case "port 22", "listenaddress 0.0.0.0:22", "listenaddress [::]:22":
			if seen[line] {
				return false
			}
			seen[line] = true
		default:
			if strings.HasPrefix(line, "port ") || strings.HasPrefix(line, "listenaddress ") {
				return false
			}
		}
	}
	return seen["port 22"] && seen["listenaddress "+required+":22"]
}

func reloadSSH(unit string) error {
	action := sshUnitAction(unit)
	if action == "" || systemctl("daemon-reload") != nil || systemctl(action, unit) != nil {
		return errors.New("не удалось применить конфигурацию SSH")
	}
	return nil
}

func (m *manager) restoreSSH(r *record) error {
	original, e := m.originalConfig(cfgPath, r)
	if e != nil {
		return e
	}
	ip, ok := sessionAddr(r.Peer)
	if !ok || sshUnitAction(r.Unit) == "" {
		return errChanged
	}
	required, loopback := "0.0.0.0", "127.0.0.1"
	if ip.Is6() {
		required, loopback = "[::]", "::1"
	}
	untouched := r.Phase == armed && !r.ConfigStarted
	if untouched && !original {
		return errChanged
	}
	// Intent precedes Rename. Only a verified unrelated listener can be ignored;
	// a live sshd on the target means a previous restore may still need reload.
	if original && r.Phase == armed && r.ConfigStarted && !portUnused(r.Port) {
		port := strconv.Itoa(r.Port)
		untouched = checkSSH("target", port, "other")
		if !untouched && !checkSSH("target", port, "ssh") {
			return errChanged
		}
	}
	originalListeners := func() bool {
		// The probe uses a set: passing 22 twice requires only sshd on 22.
		return (untouched || portUnused(r.Port)) && checkSSH("listeners", "22", required)
	}
	if !original {
		f, e := os.CreateTemp(filepath.Dir(cfgPath), ".xkit-return-*")
		if e != nil {
			return e
		}
		defer os.Remove(f.Name())
		if e = f.Close(); e != nil {
			return e
		}
		if e = configCommand(context.Background(), "/bin/cp", "-pT", "--", filepath.Join(m.dir, "sshd.before"), f.Name()); e != nil {
			return e
		}
		if e = configCommand(context.Background(), "/usr/sbin/sshd", "-t", "-f", f.Name()); e != nil {
			return e
		}
		if !restoreConfigOK(f.Name(), required) {
			return errChanged
		}
		if b, e := configBytes(f.Name()); e != nil || digest(b) != r.Original {
			return errChanged
		}
		if old, e := m.originalConfig(cfgPath, r); e != nil || old {
			return errChanged
		}
		if e = os.Rename(f.Name(), cfgPath); e != nil {
			return e
		}
	}
	// A previous attempt could have died between Rename and reload.
	if !untouched && (!original || !originalListeners()) {
		if !restoreConfigOK(cfgPath, required) {
			return errChanged
		}
		if old, e := m.originalConfig(cfgPath, r); e != nil || !old {
			return errChanged
		}
		if reloadSSH(r.Unit) != nil {
			return errRollback
		}
	}
	if systemctl("is-active", "--quiet", r.Unit) != nil || !responds22At(loopback) || !originalListeners() {
		return errRollback
	}
	if r.Phase == applying {
		return m.removePort(r)
	}
	return nil
}
