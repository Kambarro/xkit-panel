// Package masterssh coordinates a two-session change on the master only.
// Neither the web request nor a successful TCP handshake is proof of login.
package masterssh

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/util"
)

const window = 5 * time.Minute
const (
	armed    = "armed"
	writing  = "preparing"
	waiting  = "waiting"
	applying = "committing"
	finished = "ready"
	reverted = "rolled_back"
	manual   = "manual"
)

var (
	errChanged  = errors.New("состояние SSH изменилось; повторите диагностику")
	errRollback = errors.New("откат SSH не подтверждён; не закрывайте сессию, проверьте SSH и UFW вручную")
	errTimeout  = errors.New("независимый вход SSH не подтверждён вовремя")
)

// Evidence stays on this host. It must not be transported with a panel DB.
type View struct {
	State string
	Port  int
	Peer  string `json:"-"`
	Stamp string `json:"-"`
}

type policy struct {
	Kind     string          `json:"kind"`
	Peer     string          `json:"peer"`
	Snapshot json.RawMessage `json:"snapshot"`
}

type record struct {
	ID        string          `json:"owner"`
	Mode      string          `json:"mode"`
	Port      int             `json:"port"`
	Peer      string          `json:"peer"`
	Snapshot  json.RawMessage `json:"snapshot"`
	Phase     string
	Boot      string
	Deadline  int64
	Since     int64
	Confirmed bool
	Reverting bool
	// Fresh installation only. Restore only if the active file is still our candidate.
	ConfigStarted             bool
	Unit, Original, Candidate string
}

type manager struct {
	dir, portPath string
	lease         time.Duration
	now           func() time.Time
	boot          func() string
	fire          func(context.Context, string, *record) (policy, error)
	start         func(string) error
	check         func(context.Context, int, string) error
	beforeListen  func(context.Context, int, string) error
	listeners     func(int, string) error
	proof         func(int, string, int64) error
	restore       func(*record) error
}

func validPeer(s string) bool {
	ip, e := netip.ParseAddr(s)
	return e == nil && ip.String() == s && ip.Zone() == "" && !ip.Is4In6() && ip.IsGlobalUnicast()
}
func validPort(p int) bool { return p >= 10000 && p <= 65535 && p != 10250 && p != 62789 }
func validID(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 12 && s == strings.ToLower(s)
}
func (r *record) active() bool {
	return r.Phase == armed || r.Phase == writing || r.Phase == waiting || r.Phase == applying
}
func (m *manager) expired(r *record) bool {
	now := m.now().UnixNano()
	return r.Reverting || now <= 0 || r.Boot == "" || r.Boot != m.boot() || now >= r.Deadline || now < r.Since
}
func (m *manager) lock() (func(), error) {
	if e := os.Mkdir(m.dir, 0700); e != nil && !os.IsExist(e) {
		return nil, e
	}
	if e := privateDir(m.dir); e != nil {
		return nil, e
	}
	// The directory itself is stable across atomic state file replacements.
	f, e := os.Open(m.dir)
	if e != nil {
		return nil, e
	}
	stop := func() {}
	if m.lease > 0 {
		stop, e = writerLease(m.lease)
		if e != nil {
			f.Close()
			return nil, e
		}
	}
	unlock := func() { f.Close(); stop() }
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		unlock()
		return nil, e
	}
	return unlock, nil
}
func privateDir(path string) error {
	s, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !s.IsDir() || s.Mode().Perm() != 0700 || s.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errChanged
	}
	return nil
}
func (m *manager) load() (*record, error) {
	if e := privateDir(m.dir); os.IsNotExist(e) {
		return &record{}, nil
	} else if e != nil {
		return nil, e
	}
	path := filepath.Join(m.dir, "state.json")
	s, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return &record{}, nil
	}
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm() != 0600 || s.Size() > 4<<20 {
		return nil, errChanged
	}
	b, e := os.ReadFile(path)
	var r record
	if e != nil || json.Unmarshal(b, &r) != nil || !validID(r.ID) || !validPort(r.Port) || !validPeer(r.Peer) || (r.Mode != "legacy" && r.Mode != "fresh") || (!r.active() && r.Phase != finished && r.Phase != reverted && r.Phase != manual) {
		return nil, errChanged
	}
	return &r, nil
}
func (m *manager) save(r *record) error {
	b, e := json.Marshal(r)
	if e != nil {
		return e
	}
	if len(b) > 4<<20 {
		return errChanged
	}
	return util.WriteFileAtomic(filepath.Join(m.dir, "state.json"), b, 0600)
}
func (m *manager) installed(port int) bool {
	s, e := os.Lstat(m.portPath)
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0022 != 0 {
		return false
	}
	b, e := os.ReadFile(m.portPath)
	return e == nil && strings.TrimSpace(string(b)) == strconv.Itoa(port)
}
func (m *manager) inspect(ctx context.Context, p int) (View, error) {
	v, _, e := m.preview(ctx, p)
	return v, e
}
func (m *manager) preview(ctx context.Context, p int) (View, policy, error) {
	v := View{State: "unknown", Port: p}
	var a policy
	if !validPort(p) || !m.installed(p) {
		return v, a, errChanged
	}
	old, e := m.load()
	if e != nil {
		return v, a, e
	}
	if old.active() {
		if old.Port == p && old.Phase == waiting && !m.expired(old) {
			v.State = "pending"
			v.Peer = old.Peer
			return v, a, nil
		}
		return v, a, errChanged
	}
	if old.Phase == manual {
		return v, a, errRollback
	}
	a, e = m.fire(ctx, "inspect", &record{Mode: "audit", Port: p})
	if e != nil {
		return v, a, e
	}
	if a.Kind != "legacy" && a.Kind != "ready" {
		if old.Phase == finished {
			return v, a, errChanged
		}
		v.State = "manual"
		return v, a, nil
	}
	if !validPeer(a.Peer) || len(a.Snapshot) == 0 || old.Phase == finished && (a.Peer != old.Peer || p != old.Port || a.Kind != "ready") {
		return v, a, errChanged
	}
	if e = m.listeners(p, a.Peer); e != nil {
		return v, a, e
	}
	v.State = a.Kind
	v.Peer = a.Peer
	v.Stamp = fmt.Sprintf("%x", sha256.Sum256(a.Snapshot))
	return v, a, nil
}
func newOwner() string {
	var nonce [12]byte
	rand.Read(nonce[:])
	return hex.EncodeToString(nonce[:])
}
func policySource(b json.RawMessage) string {
	var snap struct {
		Source string `json:"source"`
	}
	if json.Unmarshal(b, &snap) != nil {
		return ""
	}
	return snap.Source
}
func (m *manager) arm(r *record) error {
	old, e := m.load()
	if e != nil {
		return e
	}
	if old.Phase != "" && old.Phase != reverted || !validPort(r.Port) || !validPeer(r.Peer) || len(r.Snapshot) == 0 || string(r.Snapshot) == "null" {
		return errChanged
	}
	if !validID(r.ID) {
		return errChanged
	}
	r.Boot = m.boot()
	if r.Boot == "" {
		return errChanged
	}
	now := m.now()
	if now.UnixNano() <= 0 {
		return errChanged
	}
	r.Deadline = now.Add(window).UnixNano()
	// The caller holds the lock, so tick cannot retire before publication.
	if e = m.start(r.ID); e != nil {
		return e
	}
	r.Phase = armed
	return m.save(r)
}
func (m *manager) beginLegacy(ctx context.Context, v View) (string, error) {
	unlock, e := m.lock()
	if e != nil {
		return "", e
	}
	defer unlock()
	current, a, e := m.preview(ctx, v.Port)
	if e != nil || current != v || v.State != "legacy" {
		return "", errChanged
	}
	r := &record{Mode: "legacy", Port: v.Port, Peer: v.Peer, ID: newOwner()}
	// The read-only audit must match a second snapshot bound to this transaction.
	bound, err := m.fire(ctx, "inspect", r)
	if err != nil || bound.Kind != "legacy" || policySource(a.Snapshot) == "" || policySource(bound.Snapshot) != policySource(a.Snapshot) {
		return "", errChanged
	}
	r.Snapshot = bound.Snapshot
	if e = m.check(ctx, r.Port, r.Peer); e != nil {
		return "", e
	}
	if e = m.arm(r); e != nil {
		return "", e
	}
	return r.ID, m.prepare(ctx, r)
}

// All changes are journaled before the first write. The watchdog uses the same
// lock, but does not depend on the requesting process, HTTP connection or DB.
func (m *manager) prepare(ctx context.Context, r *record) error {
	if r.Phase != armed {
		return errChanged
	}
	if e := m.guard(ctx, r); e != nil {
		return m.undo(r, e)
	}
	r.Phase = writing
	if e := m.save(r); e != nil {
		return m.undo(r, e)
	}
	if _, e := m.fire(ctx, "prepare", r); e != nil {
		return m.undo(r, e)
	}
	if e := m.guard(ctx, r); e != nil {
		return m.undo(r, e)
	}
	now := m.now()
	r.Since = now.UnixNano()
	r.Deadline = now.Add(window).UnixNano()
	r.Phase = waiting
	if e := m.save(r); e != nil {
		return m.undo(r, e)
	}
	return nil
}
func (m *manager) guard(ctx context.Context, r *record) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if m.expired(r) {
		return errTimeout
	}
	if r.Mode == "legacy" && !m.installed(r.Port) {
		return errChanged
	}
	if e := m.listeners(r.Port, r.Peer); e != nil {
		return e
	}
	if e := m.check(ctx, r.Port, r.Peer); e != nil {
		return e
	}
	if m.expired(r) {
		return errTimeout
	}
	return ctx.Err()
}
func (m *manager) confirm() (string, error) {
	unlock, e := m.lock()
	if e != nil {
		return "", e
	}
	defer unlock()
	r, e := m.load()
	if e != nil {
		return "", e
	}
	if r.Phase != waiting || r.Confirmed || r.Since == 0 || m.expired(r) {
		return "", errChanged
	}
	if e = m.proof(r.Port, r.Peer, r.Since); e != nil {
		return "", e
	}
	if m.expired(r) {
		return "", errTimeout
	}
	r.Confirmed = true
	return r.ID, m.save(r)
}
func (m *manager) step(ctx context.Context, id string) (bool, error) {
	// Avoid contending with the second session while it verifies the proof.
	if r, e := m.load(); e == nil && r.ID == id && r.Phase == waiting && !r.Confirmed && !m.expired(r) && ctx.Err() == nil {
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
	if r.ID != id || r.Phase != waiting {
		return false, errChanged
	}
	if m.expired(r) || ctx.Err() != nil {
		return false, m.undo(r, errTimeout)
	}
	if !r.Confirmed {
		return false, nil
	}
	if e = m.guard(ctx, r); e != nil {
		return false, m.undo(r, e)
	}
	if m.expired(r) {
		return false, m.undo(r, errTimeout)
	}
	r.Phase = applying
	if e = m.save(r); e != nil {
		return false, m.undo(r, e)
	}
	if _, e = m.fire(ctx, "commit", r); e != nil {
		return false, m.undo(r, e)
	}
	p, e := m.fire(ctx, "inspect", &record{Mode: "audit", Port: r.Port})
	if e != nil || p.Kind != "ready" || p.Peer != r.Peer {
		return false, m.undo(r, errChanged)
	}
	if e = m.guard(ctx, r); e != nil {
		return false, m.undo(r, e)
	}
	if r.Mode == "fresh" {
		if _, e = os.Lstat(m.portPath); !os.IsNotExist(e) {
			return false, m.undo(r, errChanged)
		}
		if e = m.publishPort(r); e != nil || !m.installed(r.Port) {
			return false, m.undo(r, errChanged)
		}
	}
	if m.expired(r) || ctx.Err() != nil {
		return false, m.undo(r, errTimeout)
	}
	done := *r
	done.Phase = finished
	done.Snapshot = nil
	if e = m.save(&done); e != nil {
		return false, m.undo(r, e)
	}
	if r.Mode == "fresh" {
		_ = os.Remove(m.witness(r.ID))
	}
	return true, nil
}
func (m *manager) abort(id string) error {
	unlock, e := m.lock()
	if e != nil {
		return e
	}
	defer unlock()
	r, e := m.load()
	if e != nil {
		return e
	}
	if r.ID != id || !r.active() {
		return errChanged
	}
	return m.undo(r, nil)
}
func (m *manager) undo(r *record, cause error) error {
	// A failed rollback is not permission to remove the last reachable listener.
	fail := func() error { r.Phase = manual; return errors.Join(cause, errRollback, m.save(r)) }
	// Retain the original phase for recovery of a possibly published port.
	// A crash or transient lock conflict must never resume forward progress.
	if !r.Reverting {
		r.Reverting = true
		if e := m.save(r); e != nil {
			return errors.Join(cause, errRollback, e)
		}
	}
	if r.Phase != armed {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		if _, e := m.fire(ctx, "rollback", r); e != nil {
			if errors.Is(e, syscall.EBUSY) {
				return errors.Join(cause, errRollback, e)
			}
			return fail()
		}
	}
	if r.Mode == "fresh" {
		if e := m.restore(r); e != nil {
			return fail()
		}
	}
	r.Phase = reverted
	if e := m.save(r); e != nil {
		return errors.Join(cause, errRollback)
	}
	return cause
}
