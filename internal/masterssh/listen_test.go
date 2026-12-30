//go:build linux

package masterssh

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Single-UID namespace cannot setgroups for preauth. Probe the actual banner.
const isolatedListeners = `
cat > /run/scan <<'SCAN'
#!/usr/bin/python3 -I
import os, socket, sys
if os.getenv('RESTORE_CASE') == 'no-v6-response' and sys.argv[-1] == '::1':
    sys.exit(1)
with socket.create_connection((sys.argv[-1], int(sys.argv[-2])), timeout=1) as s:
    if s.recv(64).startswith(b'SSH-'):
        print('localhost ssh-ed25519 fixture')
SCAN
chmod 755 /run/unit /run/scan
mount --bind /run/unit /usr/bin/systemctl
mount --bind /run/scan /usr/bin/ssh-keyscan
echo 'Include /run/family' >> /etc/ssh/sshd_config
echo 'AddressFamily any' > /run/family
/usr/sbin/sshd -D -e 2>/run/sshd.log &
for i in $(seq 1 50); do [ -s /run/sshd.pid ] && break; sleep .05; done
`

func TestSSHListenOwnerNamespace(t *testing.T) {
	runSSHNamespace(t, 1, `
cat > /run/unit <<'UNIT'
#!/bin/sh
set -eu
# The same directory must stay locked through the whole reload.
if flock -n /var/lib/xkit-ssh true; then exit 90; fi
echo "$*" >> /run/units
case "$*" in
 'is-enabled --quiet xkit-ssh-guard-'*) test ! -f /run/lost ;;
 'is-active --quiet xkit-ssh-guard-'*|'is-active --quiet ssh.service') ;;
 'daemon-reload') if [ "${CRASH_AT:-}" = restore ]; then kill -KILL "$PPID"; fi ;;
 'reload ssh.service')
   if [ -f /run/refuse ]; then rm /run/refuse; exit 1; fi
   kill -HUP "$(cat /run/sshd.pid)" ;;
 *) exit 1 ;;
esac
UNIT
mkdir -p /var/lib/xkit-panel
sed -i '/^Port 32123$/d' /etc/ssh/sshd_config
`+isolatedListeners+`
stage=/etc/ssh/sshd_config.xkit.abc123
mkdir -m 700 "$stage"
cp /etc/ssh/sshd_config "$stage/original"
SSH_CONNECTION='192.0.2.8 50101 192.0.2.1 22' /run/check -test.v -test.run '^TestSSHListenOwnerChild$'
`)
}

func TestSSHConfigCrashChild(t *testing.T) {
	point := os.Getenv("CRASH_AT")
	if os.Args[0] != "/run/check" || point == "" {
		t.Skip("namespace child")
	}
	m := host()
	r, err := m.load()
	if err != nil || r.Phase != armed {
		t.Fatal(r, err)
	}
	if point == "restore" {
		t.Fatal("survived restore", m.abort(r.ID))
	}
	unlock, err := m.lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	m.beforeListen = func(context.Context, int, string) error { return nil }
	now := m.now
	m.now = func() time.Time {
		// The last deadline check runs after publishing intent, before Rename.
		if state, e := m.load(); e == nil && state.ConfigStarted {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
		}
		return now()
	}
	t.Fatal("survived listen", m.listen(t.Context(), r, cfgPath+".xkit.abc123/candidate"))
}

func TestSSHListenOwnerChild(t *testing.T) {
	if os.Getppid() != 1 || os.Getenv("SSH_CONNECTION") != "192.0.2.8 50101 192.0.2.1 22" {
		t.Skip("namespace child")
	}
	if _, e := os.Stat("/run/check"); e != nil {
		t.Fatal(e)
	}
	const stage = cfgPath + ".xkit.abc123/"
	const next = stage + "candidate"
	before, e := configBytes(cfgPath)
	if e != nil {
		t.Fatal(e)
	}
	m := host()
	m.start = func(string) error { return nil }
	m.fire = func(context.Context, string, *record) (policy, error) {
		return policy{Kind: "public", Snapshot: json.RawMessage(`{"source":"one"}`)}, nil
	}
	sessionProbe = "import sys\nif sys.argv[1]=='connection': print('ok'); sys.exit(0)\n" + sessionProbe
	write := func(path, body string) {
		if e := os.WriteFile(path, []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
	}
	peer := adminIP
	arm := func() *record {
		write(next, "Port 32123\n"+string(before))
		out, e := os.Create("/run/owner")
		if e != nil {
			t.Fatal(e)
		}
		stdout := os.Stdout
		os.Stdout = out
		e = m.fresh(t.Context(), 32123, peer, []string{stage + "original", next, "ssh.service"})
		os.Stdout = stdout
		out.Close()
		if e != nil {
			t.Fatal(e)
		}
		id, _ := os.ReadFile("/run/owner")
		r, e := m.load()
		if e != nil || string(id) != r.ID+"\n" || !validID(r.ID) {
			t.Fatal("missing owner receipt", e)
		}
		return r
	}
	interrupt := func(point, id string) *record {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "/run/check", "-test.run=^TestSSHConfigCrashChild$")
		cmd.Env = append(os.Environ(), "CRASH_AT="+point)
		if out, err := cmd.CombinedOutput(); err == nil || cmd.ProcessState == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatalf("%s: expected SIGKILL, got %v %s", point, err, out)
		}
		r, e := m.load()
		if e != nil || r.ID != id || !r.ConfigStarted || r.Reverting != (point == "restore") {
			t.Fatalf("%s journal: %+v %v", point, r, e)
		}
		if old, e := m.originalConfig(cfgPath, r); e != nil || !old {
			t.Fatal("expected original after interruption", point, e)
		}
		write("/run/units", "")
		return r
	}
	r := interrupt("intent", arm().ID)
	foreign, e := net.Listen("tcp4", "127.0.0.1:32123")
	if e != nil {
		t.Fatal(e)
	}
	unlock, e := m.lock()
	if e != nil {
		t.Fatal(e)
	}
	// Hide the socket FD: an unverified owner is not evidence of a foreign listener.
	if e := syscall.Mount("tmpfs", "/proc/self/fd", "tmpfs", 0, ""); e != nil {
		t.Fatal(e)
	}
	err := m.restoreSSH(r)
	if e := syscall.Unmount("/proc/self/fd", 0); e != nil {
		t.Fatal(e)
	}
	unlock()
	if log, e := os.ReadFile("/run/units"); err == nil || e != nil || len(log) != 0 {
		t.Errorf("unknown target owner: err=%v log=%q", err, log)
	}
	write("/run/units", "")
	now := m.now
	m.now = func() time.Time { return now().Add(window) }
	done, watchErr := m.tick(r.ID)
	m.now = now
	state, e := m.load()
	log, logErr := os.ReadFile("/run/units")
	old, cfgErr := m.originalConfig(cfgPath, r)
	if !done || watchErr != nil || e != nil || state.Phase != reverted || !old || cfgErr != nil ||
		portUnused(r.Port) || !responds22At("127.0.0.1") || logErr != nil || string(log) != "is-active --quiet ssh.service\n" {
		t.Fatalf("busy before Rename: state=%+v original=%t err=%v log=%q", state, old, watchErr, log)
	}
	foreign.Close()
	t.Log("SIGKILL before Rename: verified foreign listener preserved, SSH 22 ready without reload")
	stale := arm().ID
	if e := Command([]string{"ssh-abort", "32123", adminIP, stale}); e != nil {
		t.Fatal(e)
	}
	write("/run/units", "")
	r = arm()
	for _, cmd := range []string{"ssh-abort", "ssh-activate", "ssh-listen", "ssh-bootstrap"} {
		for _, owner := range []string{"", stale} {
			args := []string{cmd, "32123", adminIP}
			if owner != "" {
				args = append(args, owner)
				if cmd == "ssh-listen" {
					args = append(args, next)
				}
			}
			if !IsCommand(cmd) || Command(args) == nil {
				t.Errorf("unexpected CLI dispatch: %v", args)
			}
			if state, e := m.load(); e != nil || state.ID != r.ID || state.Phase != armed {
				t.Fatalf("stale %s altered new transaction: %+v %v", cmd, state, e)
			}
		}
	}
	if log, _ := os.ReadFile("/run/units"); len(log) != 0 {
		t.Fatal("foreign operation reached systemctl")
	}
	// A valid owner is not a substitute for checking the jail before reload.
	if err := Command([]string{"ssh-listen", "32123", adminIP, r.ID, next}); err == nil || !portUnused(32123) {
		t.Fatal("started public listener without Fail2ban")
	}
	m.beforeListen = func(context.Context, int, string) error { return nil }
	listen := func() error {
		return m.continueFresh(t.Context(), 32123, peer, []string{"ssh-listen", "32123", peer, r.ID, next})
	}
	// A bind mount rejects atomic journal replacement while keeping reads valid.
	r = arm()
	const journal = guardDir + "/state.json"
	if e := exec.Command("mount", "--bind", journal, journal).Run(); e != nil {
		t.Fatal(e)
	}
	err = listen()
	if e := exec.Command("umount", journal).Run(); e != nil {
		t.Fatal(e)
	}
	if old, e := m.originalConfig(cfgPath, r); !errors.Is(err, syscall.EBUSY) || !old || e != nil {
		t.Fatalf("journal failure: old=%v cfg=%v listen=%v", old, e, err)
	}
	if e := m.abort(r.ID); e != nil {
		t.Fatal(e)
	}
	for _, when := range []string{"after arm", "during jail check"} {
		r = arm()
		write("/run/units", "")
		var foreign net.Listener
		occupy := func() {
			var err error
			foreign, err = net.Listen("tcp4", "127.0.0.1:32123")
			if err != nil {
				t.Fatal(err)
			}
		}
		if when == "after arm" {
			occupy()
		} else {
			m.beforeListen = func(context.Context, int, string) error { occupy(); return nil }
		}
		err := listen()
		state, e := m.load()
		log, _ := os.ReadFile("/run/units")
		old, cfgErr := m.originalConfig(cfgPath, r)
		if err == nil || e != nil || state.Phase != reverted || state.ConfigStarted || !old || cfgErr != nil || portUnused(32123) || strings.Contains(string(log), "daemon-reload") {
			t.Fatalf("busy %s: state=%+v err=%v log=%q", when, state, err, log)
		}
		foreign.Close()
	}
	m.beforeListen = func(context.Context, int, string) error { return nil }
	write("/run/units", "")
	r = arm()
	for _, reason := range []string{"expired", "session", "watch", "candidate", "reload"} {
		switch reason {
		case "expired":
			r.Deadline = m.now().Add(-time.Second).UnixNano()
			if e := m.save(r); e != nil {
				t.Fatal(e)
			}
		case "session":
			t.Setenv("TMUX", "detached")
		case "watch":
			write("/run/lost", "")
		case "candidate":
			write(next, "Port 22\n")
		case "reload":
			write("/run/refuse", "")
		}
		err := listen()
		state, e := m.load()
		log, _ := os.ReadFile("/run/units")
		if err == nil || e != nil || state.Phase != reverted || strings.Contains(string(log), "reload ssh.service") != (reason == "reload") {
			t.Fatalf("%s: state=%+v err=%v log=%q", reason, state, err, log)
		}
		t.Setenv("TMUX", "")
		os.Remove("/run/lost")
		write("/run/units", "")
		r = arm()
	}
	if e := listen(); e != nil {
		t.Fatal(e)
	}
	log, _ = os.ReadFile("/run/units")
	if old, e := m.originalConfig(cfgPath, r); old || e != nil || !strings.Contains(string(log), "daemon-reload\nreload ssh.service\n") || ListenerPorts(32123) != nil {
		t.Fatalf("listen: old=%v err=%v log=%q", old, e, log)
	}
	// Crash after restoring the file: the persisted intent still requires reload.
	r = interrupt("restore", r.ID)
	if portUnused(r.Port) {
		t.Fatal("new listener gone before reload")
	}
	done, watchErr = m.tick(r.ID)
	log, logErr = os.ReadFile("/run/units")
	if !done || watchErr != nil || !portUnused(r.Port) || logErr != nil || strings.Count(string(log), "reload ssh.service") != 1 {
		t.Fatalf("interrupted restore: err=%v log=%q", watchErr, log)
	}
	t.Log("SIGKILL after restore Rename: sshd target closed by one reload")
	peer = "2001:db8::2"
	t.Setenv("SSH_CONNECTION", peer+" 50101 2001:db8::1 22")
	r = arm()
	if e := listen(); e != nil || ListenerPair(r.Port, peer) != nil {
		t.Fatal("dual-stack listeners required", e)
	}
	write("/run/units", "")
	write("/run/family", "AddressFamily inet\n")
	err = m.abort(r.ID)
	state, e = m.load()
	log, _ = os.ReadFile("/run/units")
	old, cfgErr = m.originalConfig(cfgPath, r)
	if err == nil || e != nil || state.Phase != manual || cfgErr != nil || old || strings.Contains(string(log), "daemon-reload") {
		t.Fatalf("lost IPv6 via Include: state=%+v err=%v old=%v log=%q", state, err, old, log)
	}
}

func TestSSHRestoreListenersNamespace(t *testing.T) {
	runSSHNamespace(t, 5, `
# Real listeners, private systemctl. Simulate the crash after restoring the file.
cat > /run/unit <<'UNIT'
#!/bin/sh
set -eu
case "$*" in
 'daemon-reload'|'is-active --quiet ssh.service') ;;
 'reload ssh.service')
   echo reload >> /run/reloads
   if [ "$RESTORE_CASE" = retry ]; then kill -HUP "$(cat /run/sshd.pid)"; fi ;;
 *) exit 1 ;;
esac
UNIT
`+isolatedListeners+`
ss -H -ltn 'sport = :32123' | grep -q LISTEN
sed -i '/^Port 32123$/d' /etc/ssh/sshd_config
cp /etc/ssh/sshd_config /run/sshd.before
for mode in noop retry clean no-v6-response drift; do
 if [ "$mode" = drift ]; then echo 'AddressFamily inet' > /run/family; fi
 RESTORE_CASE=$mode /run/check -test.v -test.run '^TestSSHRestoreListenersChild$'
done
`)
}

func TestSSHRestoreListenersChild(t *testing.T) {
	mode := os.Getenv("RESTORE_CASE")
	if mode == "" || os.Getppid() != 1 {
		t.Skip("namespace child")
	}
	if _, e := os.Stat("/run/check"); e != nil {
		t.Fatal(e)
	}
	b, e := configBytes(cfgPath)
	if e != nil || !responds22() {
		t.Fatal("original config and answering 22 required", e)
	}
	m := &manager{dir: "/run"}
	r := &record{Unit: "ssh.service", Port: 32123, Peer: "2001:db8::2", Phase: armed, ConfigStarted: true, Original: digest(b)}
	err := m.restoreSSH(r)
	out, e := exec.Command("ss", "-H", "-ltn", "sport = :32123").Output()
	wantErr := mode == "noop" || mode == "no-v6-response" || mode == "drift"
	if e != nil || (len(out) != 0) != (mode == "noop") || (err != nil) != wantErr {
		t.Errorf("%s: restore=%v, target listeners=%q, ss=%v", mode, err, out, e)
	}
	log, _ := os.ReadFile("/run/reloads")
	if mode != "noop" && string(log) != "reload\nreload\n" {
		t.Fatalf("%s: reload history %q", mode, log)
	}
}
