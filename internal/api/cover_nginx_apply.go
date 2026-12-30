package api

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/util"
	"golang.org/x/sys/unix"
)

// The caller owns the job for both nginx and the firewall. Never reacquire it.
func coverLocked() bool {
	lock, e := os.Lstat(restoreDBPath() + ".restore.lock")
	if e != nil || !lock.Mode().IsRegular() {
		return false
	}
	fds, e := os.ReadDir("/proc/self/fd")
	if e != nil {
		return false
	}
	for _, fd := range fds {
		st, e := os.Stat("/proc/self/fd/" + fd.Name())
		if e != nil || !os.SameFile(st, lock) {
			continue
		}
		info, e := os.ReadFile("/proc/self/fdinfo/" + fd.Name())
		if e != nil {
			continue
		}
		for line := range strings.Lines(string(info)) {
			f := strings.Fields(line)
			if len(f) == 9 && f[0] == "lock:" && f[2] == "FLOCK" && f[4] == "WRITE" && f[5] == strconv.Itoa(os.Getpid()) && f[7] == "0" && f[8] == "EOF" {
				return true
			}
		}
	}
	return false
}

func coverValidate(ctx context.Context, dump string) bool {
	cmd := exec.CommandContext(ctx, "/usr/sbin/nginx", "-T")
	var diag bytes.Buffer
	cmd.Stderr = &diag
	out, e := cmd.Output()
	return e == nil && string(out) == dump && !strings.Contains(strings.ToLower(diag.String()), "conflicting server name")
}

func (s *Server) coverCheck(ctx context.Context, before *coverSnapshot, want *coverLayout) bool {
	w := s.webPanel()
	if w == nil || w.conf != before.w.conf || w.mode != before.w.mode || !coverRootMatches(w.conf) || s.webContent(w) == nil || w.index != before.w.index || !w.leaf.Equal(before.w.leaf) {
		return false
	}
	actual := coverFiles(ctx, s.domain, w.conf)
	return actual != nil && actual.addr == want.addr && maps.Equal(actual.files, want.files) && coverPID() == before.w.pid && coverLocked() && ctx.Err() == nil
}

// Re-read the exact candidate before signalling the pinned master. An exit
// status alone cannot tell us whether the new worker generation is serving.
func (s *Server) coverReload(ctx context.Context, fd, port int, before *coverSnapshot, want *coverLayout, rollback bool) (sent, ok bool) {
	pid := before.w.pid
	if !coverValidate(ctx, want.dump()) {
		return false, false
	}
	prev := coverWorkers(pid, time.Time{})
	if !rollback && (prev != before.generation || !before.sockets(ctx, pid, port)) {
		return false, false
	}
	if !s.coverCheck(ctx, before, want) || unix.PidfdSendSignal(fd, unix.SIGHUP, nil, 0) != nil {
		return false, false
	}
	deadline := time.Now().Add(5 * time.Second)
	for ctx.Err() == nil && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		gen := coverWorkers(pid, time.Time{})
		if gen == "" || slices.ContainsFunc(strings.Fields(gen), func(p string) bool { return slices.Contains(strings.Fields(prev), p) }) {
			continue
		}
		live := s.coverSnapshot(ctx, port)
		return true, live != nil && live.w.pid == pid && live.generation == gen && maps.Equal(live.files, want.files) && live.w.index == before.w.index && live.w.leaf.Equal(before.w.leaf) && coverLocked()
	}
	return true, false
}

func coverMove(from, to, data string) bool {
	conf, m, e := panelNginxFile(from)
	return e == nil && m == 0600 && conf == data && unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE) == nil
}

// Removing requires the durable owner recorded by the caller, not just a
// matching filename. The backup stays private and outside the *.conf glob.
func (s *Server) applyCoverNginx(ctx context.Context, port int, enable bool, stamp string, owner ...string) error {
	if ctx.Err() != nil || stamp == "" || !coverLocked() || len(owner) > 1 || len(owner) == 0 && !enable {
		return errWebChanged
	}
	id := ""
	if len(owner) == 0 {
		id = util.RandomHex(16)
	} else {
		id = owner[0]
	}
	if !coverID.MatchString(id) {
		return errWebChanged
	}
	ctx, stop := context.WithTimeout(ctx, 20*time.Second)
	defer stop()
	before := s.coverSnapshot(ctx, port)
	state, key := before.state(port)
	if key != stamp || enable && state != "absent" || !enable && (state != "ready" || before.owners[port] != id) {
		return errWebChanged
	}
	for p, other := range before.owners {
		if p != port && other == id {
			return errWebChanged
		}
	}
	pid, _ := strconv.Atoi(before.w.pid)
	fd, e := unix.PidfdOpen(pid, 0)
	if e != nil {
		return errWebChanged
	}
	defer unix.Close(fd)
	if !coverValidate(ctx, before.dump()) || !s.coverCheck(ctx, before, before.coverLayout) {
		return errWebChanged
	}
	path := coverPath(port)
	data := coverConfig(s.domain, before.addr, port, id)
	dir, err := os.MkdirTemp(coverDir, ".xkit-cover-")
	if err != nil {
		return errWebChanged
	}
	defer os.Remove(dir)
	tmp := dir + "/site"
	candidate := *before.coverLayout
	candidate.files = maps.Clone(before.files)
	from, to := path, tmp
	if enable {
		if !saveWebBackup(tmp, []byte(data)) {
			return errWebChanged
		}
		defer os.Remove(tmp)
		candidate.files[path] = data
		from, to = tmp, path
	} else {
		if !saveWebBackup(path+"."+stamp+".bak", []byte(data)) {
			return errWebChanged
		}
		delete(candidate.files, path)
	}
	d, e := os.Open(coverDir)
	if e != nil {
		return errWebChanged
	}
	defer d.Close()
	if !s.coverCheck(ctx, before, before.coverLayout) || !coverMove(from, to, data) {
		return errWebChanged
	}
	sent, ok := false, false
	if d.Sync() == nil {
		sent, ok = s.coverReload(ctx, fd, port, before, &candidate, false)
	}
	if ok {
		if !enable {
			os.Remove(tmp)
		}
		return nil
	}
	rb, cancel := context.WithTimeout(context.WithoutCancel(ctx), 12*time.Second)
	defer cancel()
	if !coverMove(to, from, data) || d.Sync() != nil {
		return errWebManual
	}
	// Restoring the withdrawn inode also changes ctime; verify a fresh generation.
	if sent || !enable {
		if _, ok := s.coverReload(rb, fd, port, before, before.coverLayout, true); !ok {
			return errWebManual
		}
	} else if !s.coverCheck(rb, before, before.coverLayout) || !before.sockets(rb, before.w.pid, port) {
		return errWebManual
	}
	return errors.New("Не удалось изменить сайт. Прежняя конфигурация nginx восстановлена")
}
