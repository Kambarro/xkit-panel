package masterssh

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/util"
)

// Port publication is create-only. Keep an independent inode witness across a
// crash between publication and the durable terminal receipt.
func (m *manager) witness(id string) string {
	return filepath.Join(filepath.Dir(m.portPath), ".ssh-port-"+id)
}
func (m *manager) publishPort(r *record) error {
	if !validID(r.ID) {
		return errChanged
	}
	src := m.witness(r.ID)
	if _, e := os.Lstat(src); !os.IsNotExist(e) {
		return errChanged
	}
	if e := util.WriteFileAtomic(src, []byte(strconv.Itoa(r.Port)+"\n"), 0600); e != nil {
		return e
	}
	if e := os.Link(src, m.portPath); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(m.portPath))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (m *manager) removePort(r *record) error {
	a, e := os.Lstat(m.portPath)
	if os.IsNotExist(e) {
		return nil
	}
	b, err := os.Lstat(m.witness(r.ID))
	if e != nil || err != nil || !os.SameFile(a, b) || !m.installed(r.Port) {
		return errChanged
	}
	if e = os.Remove(m.portPath); e != nil {
		return e
	}
	return os.Remove(m.witness(r.ID))
}
func (m *manager) run(ctx context.Context, id string) error {
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), m.abort(id))
		case <-timer.C:
		}
		done, e := m.step(ctx, id)
		if done || e != nil {
			return e
		}
	}
}

// Called only by the explicit owner action, under the panel maintenance lock.
func runMigration(ctx context.Context, preview View) error {
	m := host()
	id, e := m.beginLegacy(ctx, preview)
	if e != nil {
		return e
	}
	return m.run(ctx, id)
}
func Inspect(ctx context.Context, port int) (View, error) { return host().inspect(ctx, port) }

func IsCommand(arg string) bool {
	switch arg {
	case "ssh-policy-version", "ssh-confirm", "ssh-preflight", "ssh-arm", "ssh-bootstrap", "ssh-listen", "ssh-activate", "ssh-abort", "ssh-watch":
		return true
	}
	return false
}

// These commands run before opening any panel DB. In particular confirmation
// cannot start a second server or claim a migration from a previous machine.
func Command(args []string) error {
	if len(args) == 0 || !IsCommand(args[0]) {
		return errChanged
	}
	if len(args) == 1 && args[0] == "ssh-policy-version" {
		fmt.Println("1")
		return nil
	}
	if os.Geteuid() != 0 {
		return errors.New("для подтверждения войдите в независимую сессию SSH от root")
	}
	m := host()
	if len(args) == 2 && args[0] == "ssh-watch" {
		return m.watch(args[1])
	}
	if len(args) == 1 && args[0] == "ssh-confirm" {
		if _, e := m.confirm(); e != nil {
			return e
		}
		fmt.Println("Независимый вход подтверждён. Не закрывайте сессии до итоговой проверки правил в установщике или Докторе.")
		return nil
	}
	if len(args) < 3 {
		return errChanged
	}
	port, e := strconv.Atoi(args[1])
	peer := args[2]
	if e != nil || strconv.Itoa(port) != args[1] || !validPort(port) || !validPeer(peer) {
		return errChanged
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGTERM, os.Interrupt)
	defer stop()
	switch args[0] {
	case "ssh-bootstrap", "ssh-listen", "ssh-abort", "ssh-activate":
		want := 4
		if args[0] == "ssh-listen" {
			want++
		}
		if len(args) != want || !validID(args[3]) {
			return errChanged
		}
		// Fresh package installation has its own three-minute timeout.
		if args[0] == "ssh-bootstrap" {
			m.lease = 4 * time.Minute
		}
		if e = m.continueFresh(ctx, port, peer, args); e != nil || args[0] != "ssh-activate" {
			return e
		}
		fmt.Fprintf(os.Stderr, "\nСохраните текущий вход. За 5 минут с того же IP (%s) откройте НОВУЮ SSH-сессию и подтвердите вход от root:\n  ssh -o ControlPath=none -p %d root@адрес_сервера\n  %s ssh-confirm\nБез подтверждения изменения SSH и UFW будут отменены.\n", peer, port, guardBinary)
		return m.run(ctx, args[3])
	case "ssh-preflight", "ssh-arm":
		if args[0] == "ssh-preflight" && len(args) != 3 || args[0] == "ssh-arm" && len(args) != 6 {
			return errChanged
		}
		return m.fresh(ctx, port, peer, args[3:])
	}
	return errChanged
}
func (m *manager) fresh(ctx context.Context, port int, peer string, config []string) error {
	if _, e := os.Lstat("/var/lib/xkit-panel/panel.db"); !os.IsNotExist(e) {
		return errChanged
	}
	if _, e := os.Lstat(m.portPath); !os.IsNotExist(e) {
		return errChanged
	}
	if actual, e := CurrentSession(22); e != nil || actual != peer {
		return errors.New("не подтверждена текущая SSH-сессия на 22")
	}
	if len(config) > 0 {
		unlock, e := m.lock()
		if e != nil {
			return e
		}
		defer unlock()
	}
	old, e := m.load()
	if e != nil || old.Phase != "" && old.Phase != reverted {
		return errChanged
	}
	if len(config) == 0 {
		if e = prepareNFT(ctx); e != nil {
			return e
		}
	}
	r := &record{ID: newOwner(), Port: port, Peer: peer, Mode: "fresh"}
	a, e := m.fire(ctx, "inspect", r)
	if e != nil {
		return e
	}
	if a.Kind != "public" && a.Kind != "inactive" {
		return errors.New("не подтверждена стандартная политика UFW. SSH не изменён; проверьте правила вручную")
	}
	if len(config) == 0 {
		return nil
	}
	if len(config) != 3 || sshUnitAction(config[2]) == "" {
		return errChanged
	}
	r.Snapshot = a.Snapshot
	r.Unit = config[2]
	if e = m.keepConfig(cfgPath, config[0], config[1], r); e != nil {
		return e
	}
	if e = m.arm(r); e != nil {
		return e
	}
	if _, e = fmt.Println(r.ID); e != nil {
		return m.undo(r, e)
	}
	return nil
}

func (m *manager) continueFresh(ctx context.Context, port int, peer string, args []string) error {
	unlock, e := m.lock()
	if e != nil {
		return e
	}
	defer unlock()
	r, e := m.load()
	if e != nil || r.Mode != "fresh" || r.ID != args[3] || r.Port != port || r.Peer != peer {
		return errChanged
	}
	if args[0] == "ssh-abort" {
		if r.Phase == reverted {
			return nil
		}
		if !r.active() {
			return errChanged
		}
		return m.undo(r, nil)
	}
	if r.Phase != armed {
		return errChanged
	}
	if ctx.Err() != nil || m.expired(r) {
		return m.undo(r, errTimeout)
	}
	if current, e := CurrentSession(22); e != nil || current != peer {
		return m.undo(r, errChanged)
	}
	wantOriginal := args[0] != "ssh-activate"
	if old, e := m.originalConfig(cfgPath, r); e != nil || old != wantOriginal {
		return m.undo(r, errChanged)
	}
	if args[0] == "ssh-activate" {
		return m.prepare(ctx, r)
	}
	if _, e := os.Lstat("/var/lib/xkit-panel/panel.db"); !os.IsNotExist(e) {
		return m.undo(r, errChanged)
	}
	if e = watchActive(r.ID); e != nil || ctx.Err() != nil || m.expired(r) {
		return m.undo(r, errChanged)
	}
	if args[0] == "ssh-bootstrap" {
		// A delayed installer must not bootstrap another owner's jail.
		e = securityapi.BootstrapSSHGuard(strconv.Itoa(port)+",22", r.ID)
	} else {
		e = m.listen(ctx, r, args[4])
	}
	if e != nil {
		return m.undo(r, e)
	}
	if ctx.Err() != nil || m.expired(r) {
		return m.undo(r, errTimeout)
	}
	return nil
}
