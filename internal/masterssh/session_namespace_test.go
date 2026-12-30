//go:build linux

package masterssh

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func runSSHNamespace(t *testing.T, passes int, script string) {
	t.Helper()
	if os.Getenv("XKIT_SSH_NAMESPACE_TEST") != "1" {
		t.Skip("requires unshare and OpenSSH")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Close()
	cmd := exec.CommandContext(ctx, "unshare", "-Urnmpif", "--mount-proc", "--propagation", "private", "--kill-child", "/bin/sh", "-eu", "-c", `set -eu
umask 022
cd /
for d in /run /var /tmp /etc /home /root;do mount -t tmpfs -o mode=755 tmpfs "$d";done
cd /run
mkdir -p /run/sshd /etc/ssh /var/log
ip link set lo up
ip addr add 192.0.2.1/32 dev lo
ip addr add 192.0.2.2/32 dev lo
ip -6 addr add 2001:db8::1/128 dev lo nodad
ip -6 addr add 2001:db8::2/128 dev lo nodad
printf '%s\n' 'root:x:0:0:root:/root:/bin/sh' 'tester:x:1000:1000:tester:/home:/bin/sh' 'sshd:x:1000:1000:sshd:/run/sshd:/bin/false' >/etc/passwd
printf '%s\n' tester:x:1000: >/etc/group
printf '%s\n' 'tester:*:1:0:99999:7:::' >/etc/shadow
printf '%s\n' 'Port 22' 'Port 32123' 'HostKey /run/host' 'AuthorizedKeysFile /run/key.pub' 'PidFile /run/sshd.pid' 'PasswordAuthentication no' 'StrictModes no' 'GatewayPorts clientspecified' 'PermitRootLogin prohibit-password' 'UsePAM no' > /etc/ssh/sshd_config
for f in /run/host /run/key;do ssh-keygen -q -t ed25519 -N '' -f "$f";done
cp /proc/self/fd/3 /run/check
chmod 755 /run/check
`+script)
	cmd.ExtraFiles = []*os.File{exe}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "GOMAXPROCS=1", "GOPROXY=off", "GORACE=atexit_sleep_ms=0"}
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(out), "--- PASS: TestSSH"); got != passes {
		t.Fatalf("child passes: got %d, want %d", got, passes)
	}
}

func TestSSHSessionNamespace(t *testing.T) {
	runSSHNamespace(t, 6, `
# В однопользовательском namespace setgroups запрещён. Запускаем пакетный sshd без смены uid.
exec unshare --map-user=1000 --map-group=1000 /bin/sh -eu <<'SH'
/usr/sbin/sshd -p 32123 -D -e &
for addr in 192.0.2. 2001:db8::;do
 src=${addr}1; dst=${addr}2
 printf '[%s]:32123 %s\n' "$dst" "$(cat /run/host.pub)" > /run/known
 ssh_test() {
  ssh -n -F /dev/null -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectionAttempts=3 -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/run/known -p 32123 -i /run/key -b "$src" "$@"
 }
 ssh_test -M -S /run/control -fN -o ExitOnForwardFailure=yes -R "[$dst]:32124:[$dst]:32123" tester@"$dst"
 old=$(ssh_test -S /run/control tester@"$dst" 'printenv SSH_CONNECTION')
 since=$(python3 -I -c 'import time; print(time.clock_gettime_ns(time.CLOCK_BOOTTIME))')
 probe="GOMAXPROCS=1 GORACE=atexit_sleep_ms=0 SINCE=$since PEER=$src /run/check -test.v -test.run '^TestSSHSessionChild$'"
 python3 -I - "$src" "$dst" "$probe" <<'PY'
import socket, subprocess, sys
src, dst, probe = sys.argv[1:]
with socket.create_connection((dst,32124),timeout=4,source_address=(src,0)) as f:
    assert f.recv(32).startswith(b'SSH-')
    spoof = f'{src} {f.getsockname()[1]} {dst} 32124'
    subprocess.run(['ssh','-n','-F','/dev/null','-S','/run/control','tester@'+dst,
                    f'XKIT_SSH_CASE=old FORWARD="{spoof}" '+probe], check=True)
PY
 ssh_test -S none tester@"$dst" "XKIT_SSH_CASE=fresh OLD='$old' $probe"
 XKIT_SSH_CASE=outside SSH_CONNECTION="$old" /run/check -test.v -test.run '^TestSSHSessionChild$'
 ssh_test -S /run/control -O exit tester@"$dst"
done
SH
`)
}

func TestSSHSessionChild(t *testing.T) {
	mode := os.Getenv("XKIT_SSH_CASE")
	if mode == "" {
		t.Skip("namespace child")
	}
	if _, err := os.Stat("/run/check"); err != nil {
		t.Fatal(err)
	}
	const port = 32123
	peer, err := CurrentSession(port)
	if mode == "outside" {
		if err == nil || peer != "" {
			t.Fatal("accepted copied SSH_CONNECTION")
		}
		return
	}
	if err != nil || peer != os.Getenv("PEER") {
		t.Fatalf("peer=%q: %v", peer, err)
	}
	since, err := strconv.ParseInt(os.Getenv("SINCE"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	err = VerifyNewSession(port, peer, since)
	if mode == "old" {
		if err == nil {
			t.Fatal("accepted new channel on old TCP connection")
		}
		t.Setenv("SSH_CONNECTION", os.Getenv("FORWARD"))
		if _, err := CurrentSession(32124); err == nil {
			t.Fatal("accepted sshd-owned TCP forward instead of transport")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	now := bootNanos()
	if now <= since || now-since > int64(45*time.Second) {
		t.Fatalf("CLOCK_BOOTTIME mismatch: now=%d, since=%d", now, since)
	}
	if VerifyNewSession(port, "192.0.2.3", since) == nil || VerifyNewSession(port, peer, now) == nil || VerifyNewSession(port, peer, 0) == nil {
		t.Fatal("wrong peer or since")
	}
	if _, err := CurrentSession(22); err == nil {
		t.Fatal("wrong port")
	}
	conn := os.Getenv("SSH_CONNECTION")
	fields := strings.Fields(conn)
	for _, fake := range []string{"", os.Getenv("OLD"), conn + " extra", strings.Replace(conn, fields[1], "1", 1), strings.Replace(conn, fields[2], "192.0.2.9", 1), "::ffff:192.0.2.1 1 ::ffff:192.0.2.2 32123", "127.0.0.1 1 127.0.0.2 32123"} {
		t.Setenv("SSH_CONNECTION", fake)
		if got, err := CurrentSession(port); err == nil || got != "" {
			t.Fatalf("accepted %q", fake)
		}
	}
	t.Setenv("SSH_CONNECTION", conn)
	t.Setenv("TMUX", "test")
	if _, err := CurrentSession(port); err == nil {
		t.Fatal("accepted tmux")
	}
}

func TestSSHListenersNamespace(t *testing.T) {
	runSSHNamespace(t, 22, `
# Только в private mount namespace: PID 1 и systemctl моделируют активацию.
mount --bind /usr/bin/python3 /usr/lib/systemd/systemd
printf '%s\n' '#!/bin/sh' 'case "$*" in' ' *ssh.socket) cat /run/socket;;' ' *ssh.service) cat /run/service;;' ' *) exit 1;;esac' >/run/unit
chmod 755 /run/unit
mount --bind /run/unit /usr/bin/systemctl
exec /usr/lib/systemd/systemd -I - <<'PY'
import os, socket, subprocess, time
from pathlib import Path
config = Path('/etc/ssh/sshd_config')
original = config.read_text()

def check(label, families='none'):
    print(label, flush=True)
    subprocess.run(['/run/check','-test.run','^TestSSHListenerChild$','-test.v'],
                   env=dict(os.environ, XKIT_WANT=families), check=True)

def ready(count):
    for _ in range(60):
        rows = subprocess.check_output(['ss','-H','-ltnpe','-O'], text=True)
        if rows.count('"sshd",pid=') == count:
            return
        time.sleep(.04)
    raise SystemExit(rows)

cmd = ['/usr/sbin/sshd','-D','-e']
for settings, expected, count in [('', '46', 4), ('AddressFamily inet\n', '4', 2), ('AddressFamily inet6\n', '6', 2),
                                   ('ListenAddress 0.0.0.0:22\nListenAddress [::]:32123\n', 'none', 2),
                                   ('ListenAddress 127.0.0.1:22\nListenAddress 0.0.0.0:32123\n', 'none', 2),
                                   ('ListenAddress 0.0.0.0:22\nListenAddress [::1]:32123\n', 'none', 2)]:
    config.write_text(original+settings)
    server = subprocess.Popen(cmd)
    ready(count)
    check('classic: '+settings,expected)
    if not settings:
        for extra in ['Port 2222\n', 'Port 22\n', 'ListenAddress 0.0.0.0\n', 'BadOption yes\n']:
            config.write_text(original+extra)
            check('config mismatch: '+extra)
        config.write_text(original)
        other = subprocess.Popen(cmd+['-p','32222'])
        ready(6)
        check('additional sshd')
        other.terminate(); other.wait()
    server.terminate(); server.wait()

config.write_text(original)
Path('/run/alternate').write_text(original)
server = subprocess.Popen(cmd+['-f','/run/alternate'])
ready(4)
check('non-default config not checked by sshd -T')
server.terminate(); server.wait()
check('no sshd')
listeners = []
for port in [22,32123]:
    s = socket.socket(socket.AF_INET6)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(('::',port)); s.listen(); listeners.append(s)
check('only PID 1')
pid = os.fork()
if pid == 0:
    for fd, s in enumerate(listeners,3):
        os.dup2(s.fileno(),fd)
    os.environ.update(LISTEN_PID=str(os.getpid()),LISTEN_FDS='2')
    os.execv(cmd[0],cmd)
ready(2)
unit = Path('/run/socket')
service = Path('/run/service')
active = 'ActiveState=active\nLoadState=loaded\n'
meta = active+'Id=ssh.socket\nTriggers=ssh.service\nListen=[::]:22 (Stream)\nListen=[::]:32123 (Stream)\n'
daemon = active+f'Id=ssh.service\nMainPID={pid}\n'
unit.write_text(meta); service.write_text(daemon)
check('activated dual-stack', '46')
unit.write_text(meta.replace('\nListen=[::]:32123',' [::]:32123'))
check('combined Listen', '46')
for bad in [meta.replace('32123','32124'),meta.replace('ssh.service','other.service'),meta+'Listen=[::]:9999 (Stream)\n']:
    unit.write_text(bad);check('wrong socket unit')
unit.write_text(meta)
for bad in [daemon.replace('=active','=inactive'),daemon.replace(f'={pid}', '=1')]:
    service.write_text(bad);check('wrong service')
service.write_text(daemon)
subprocess.Popen(['sleep','30'],pass_fds=(listeners[0].fileno(),))
check('unrelated FD owner')
PY
`)
}

func TestSSHListenerChild(t *testing.T) {
	want := os.Getenv("XKIT_WANT")
	if want == "" || os.Getppid() != 1 {
		t.Skip("namespace child")
	}
	if _, err := os.Stat("/run/check"); err != nil {
		t.Fatal(err)
	}
	if err := ListenerPorts(32123); (err == nil) != (want != "none") {
		t.Fatalf("want %s, got %v", want, err)
	}
	for family, peer := range map[string]string{"4": "192.0.2.1", "6": "2001:db8::1"} {
		if err := ListenerPair(32123, peer); (err == nil) != strings.Contains(want, family) {
			t.Errorf("peer %s, want families %s, got %v", peer, want, err)
		}
	}
	if ListenerPair(32123, "") == nil || ListenerPair(32123, "::ffff:192.0.2.1") == nil {
		t.Fatal("accepted ambiguous or empty peer")
	}
}
