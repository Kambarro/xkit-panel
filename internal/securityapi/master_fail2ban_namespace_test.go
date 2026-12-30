//go:build linux

package securityapi

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Только явно запрошенный e2e; нет fallback на системные пути при отказе unshare/mount.
func TestMasterFail2banNamespace(t *testing.T) {
	runMasterFail2banNamespace(t, false, false)
}

func TestMasterFail2banSocketNamespace(t *testing.T) {
	runMasterFail2banNamespace(t, true, false)
}

func TestMasterFail2banBansNamespace(t *testing.T) {
	runMasterFail2banNamespace(t, false, true)
}

func runMasterFail2banNamespace(t *testing.T, activation, bans bool) {
	if os.Getenv("XKIT_F2B_NAMESPACE_TEST") != "1" {
		t.Skip("requires unshare, nft, fail2ban and sshd")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Close()
	cmd := exec.CommandContext(ctx, "unshare", "-Urnmpif", "--mount-proc", "--propagation", "private", "/bin/sh", "-eu", "-c", `
for d in /run /var /tmp /etc;do mount -t tmpfs -o mode=755 tmpfs "$d";done
cd /tmp
mount -t tmpfs -o mode=755 tmpfs /home
ip link set lo up
umask 022
mkdir -p /run/sshd /run/fail2ban /var/lib/fail2ban
python3 - <<'PY'
import os
from pathlib import Path
files = {
  "/tmp/bin/nft": "#!/bin/sh\ncase \"$*\" in 'add element '*192.0.2.9*) exit 1;;esac\nif [ \"$*\" = '-j -f -' ] && [ -f /run/fail-first-change ]; then\n rm /run/fail-first-change\n /usr/sbin/nft \"$@\" || exit 99\n : >/run/applied\n exit 1\nfi\nexec /usr/sbin/nft \"$@\"\n",
  "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nsshd:x:65534:65534:sshd:/run/sshd:/bin/false\n",
  "/etc/group": "root:x:0:\nsshd:x:65534:\n",
  "/etc/services": "ssh 22/tcp\n",
  "/etc/protocols": "tcp 6 TCP\nudp 17 UDP\nicmp 1 ICMP\n",
  "/etc/ssh/sshd_config": "Port 22\nPort 32123\nListenAddress 0.0.0.0\nHostKey /run/test_host\nPidFile /run/sshd.pid\nPasswordAuthentication no\nUsePAM no\n",
  "/etc/fail2ban/fail2ban.conf": "[Definition]\nloglevel = INFO\nlogtarget = /var/log/fail2ban.log\nsocket = /run/fail2ban/fail2ban.sock\npidfile = /run/fail2ban/fail2ban.pid\ndbfile = /var/lib/fail2ban/test.sqlite3\nallowipv6 = no\n",
  "/etc/fail2ban/jail.conf": "[DEFAULT]\nbackend = polling\nbantime = 3600\nfindtime = 600\nmaxretry = 5\nusedns = no\n[sshd]\nport = 22\nprotocol = tcp\nfilter = sshd\nlogpath = /var/log/auth.log\naction = nftables-multiport[name=sshd, port=\"%(port)s\", protocol=\"%(protocol)s\"]\n",
  "/etc/fail2ban/jail.d/defaults-debian.conf": "[sshd]\nenabled = true\n",
  "/etc/fail2ban/filter.d/sshd.conf": "[Definition]\nfailregex = ^Failed from <HOST>$\n",
  "/etc/fail2ban/action.d/nftables-multiport.conf": "[INCLUDES]\nbefore = nftables.conf\n",
  "/etc/fail2ban/action.d/nftables.conf": "[Definition]\nactionstart = nft add table inet f2b-table\n              nft -- add chain inet f2b-table f2b-chain \\{ type filter hook input priority -1 \\; \\}\n              nft add set inet f2b-table addr-set-<name> \\{ type ipv4_addr \\; \\}\n              nft add rule inet f2b-table f2b-chain <protocol> dport \\{ <port> \\} ip saddr @addr-set-<name> reject\nactioncheck = nft list set inet f2b-table addr-set-<name>\nactionstop = nft delete table inet f2b-table\nactionban = nft add element inet f2b-table addr-set-<name> \\{ <ip> \\}\nactionunban = nft delete element inet f2b-table addr-set-<name> \\{ <ip> \\}\n[Init]\nname = default\nport = ssh\nprotocol = tcp\nactionstart_on_demand = true\n",
  "/var/log/auth.log": "",
  "/var/lib/xkit-panel/ssh_port": "32123\n",
  "/tmp/bin/systemctl": "#!/bin/sh\ncase \"$*\" in\n \"is-active --quiet fail2ban\") fail2ban-client ping >/dev/null;;\n \"is-enabled fail2ban\") echo enabled;;\n *) exit 99;;\nesac\n",
  "/tmp/bin/dpkg-query": "#!/bin/sh\n[ \"$*\" = '-W -f=${Conffiles} fail2ban' ] || exit 99\nfor path in /etc/fail2ban/jail.conf /etc/fail2ban/jail.d/*.conf /etc/fail2ban/action.d/*.conf /etc/fail2ban/filter.d/*.conf;do\n  sum=$(md5sum \"$path\") || exit 1\n  echo \" $path ${sum%% *}\"\ndone\n"
}
if not os.environ.get('ACTIVATION'):
    # Второе семейство запускает собственный набор только при первом IPv6-бане.
    files['/etc/ssh/sshd_config'] += 'ListenAddress ::\n'
    config = '/etc/fail2ban/fail2ban.conf'
    files[config] = files[config].replace('allowipv6 = no', 'allowipv6 = yes')
    action = '/etc/fail2ban/action.d/nftables.conf'
    files[action] = (files[action].replace('actionstart_on_demand = true', '')
                     .replace('addr-set-', '<prefix>-').replace('ipv4_addr','<kind>')
                     .replace(' ip saddr ', ' <proto> saddr ') + '''
prefix = addr-set
kind = ipv4_addr
proto = ip
[Init?family=inet6]
prefix = addr6-set
kind = ipv6_addr
proto = ip6
''')
    if os.environ.get('BAN_MISMATCH'):
        files['/etc/fail2ban/jail.d/zz-xkit-sshd-ports.local'] = '[sshd]\nport = 32123,22\n'
for path,text in files.items():
 p=Path(path);p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
PY
chmod 0700 /tmp/bin/*
export PATH=/tmp/bin:$PATH
ssh-keygen -q -t ed25519 -N '' -f /run/test_host
if [ "${ACTIVATION:-}" = 1 ]; then
 # Только в приватном mount namespace: PID 1 передаёт настоящие FD пакетному sshd.
 mount --bind /usr/bin/python3 /usr/lib/systemd/systemd
 exec /usr/lib/systemd/systemd -I - <<'PY'
import os, socket, subprocess, time
sockets = []
for addr in [('0.0.0.0',32123),('::',32123),('127.0.0.1',22)]:
    s = socket.socket(socket.AF_INET6 if addr[0]=='::' else socket.AF_INET)
    if s.family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    s.bind(addr)
    s.listen()
    sockets.append(s)
pid = os.fork()
if pid == 0:
    for i, s in enumerate(sockets, 3):
        os.dup2(s.fileno(), i)
    os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS=str(len(sockets)))
    os.execv('/usr/sbin/sshd', ['/usr/sbin/sshd','-D','-e','-f','/etc/ssh/sshd_config'])
with open('/tmp/bin/systemctl','w') as f:
    f.write(f'''#!/bin/sh
case "$*" in
 'is-active --quiet fail2ban') fail2ban-client ping >/dev/null;;
 'is-enabled fail2ban') echo enabled;;
 show*ssh.socket*) printf '%s\n' 'Listen=0.0.0.0:32123 (Stream)' 'Listen=[::]:32123 (Stream)' 'Listen=127.0.0.1:22 (Stream)' 'Id=ssh.socket' 'Triggers=ssh.service' 'LoadState=loaded' 'ActiveState=active';;
 show*ssh.service*) printf '%s\n' 'MainPID={pid}' 'Id=ssh.service' 'LoadState=loaded' 'ActiveState=active';;
 *) exit 99;;
esac
''')
for _ in range(50):
    ss = subprocess.check_output(['ss','-H','-ltnpe','-O'],text=True)
    if ss.count('"sshd",pid=') == ss.count('"systemd",pid=1,') == 3:
        break
    time.sleep(.04)
else:
    raise SystemExit('sshd did not inherit sockets: '+ss)
print(ss,flush=True)
subprocess.run(['fail2ban-client','-x','start'],check=True)
subprocess.run(['fail2ban-client','set','sshd','banip','192.0.2.3'],check=True)
open('/run/fail-first-change','w').close()
for mode in ('rollback','success'):
    os.environ.update(XKIT_F2B_CHILD='1',XKIT_CHECK=mode)
    subprocess.run(['/proc/self/fd/3','-test.run','^TestMasterFail2banChild$','-test.v'],pass_fds=(3,),check=True)
    assert os.path.exists('/run/applied')
PY
fi
/usr/sbin/sshd -f /etc/ssh/sshd_config -E /var/log/sshd.log
ss -H -ltnp
fail2ban-client -t
fail2ban-client -x start
export XKIT_F2B_CHILD=1
if [ "${BAN_MISMATCH:-}" = 1 ]; then
 fail2ban-client set sshd banip 192.0.2.41 192.0.2.42 2001:db8::42
 nft delete element inet f2b-table addr-set-sshd '{ 192.0.2.42 }'
 nft delete element inet f2b-table addr6-set-sshd '{ 2001:db8::42 }'
 rules=$(nft -j list table inet f2b-table)
 jail=$(fail2ban-client get sshd banip)
 XKIT_CHECK=bans /proc/self/fd/3 -test.run '^TestMasterFail2banChild$' -test.v
 [ "$rules" = "$(nft -j list table inet f2b-table)" ]
 [ "$jail" = "$(fail2ban-client get sshd banip)" ]
 ip addr add 192.0.2.41/32 dev lo
 ip addr add 192.0.2.42/32 dev lo
 ip -6 addr add 2001:db8::42/128 dev lo nodad
else
XKIT_CHECK=pending /proc/self/fd/3 -test.run '^TestMasterFail2banChild$' -test.v
fail2ban-client set sshd banip 192.0.2.3
nft -j list table inet f2b-table
: >/run/fail-first-change
XKIT_CHECK=rollback /proc/self/fd/3 -test.run '^TestMasterFail2banChild$' -test.v
[ -f /run/applied ]
nft list table inet f2b-table
/proc/self/fd/3 -test.run '^TestMasterFail2banChild$' -test.v
fail2ban-client get sshd banip
nft -j list table inet f2b-table
ss -H -ltnp
fail2ban-client set sshd banip 192.0.2.9
fail2ban-client status sshd
XKIT_CHECK=failed /proc/self/fd/3 -test.run '^TestMasterFail2banChild$' -test.v
fail2ban-client set sshd unbanip 192.0.2.9
ip addr add 192.0.2.8/32 dev lo
ip -6 addr add 2001:db8::8/128 dev lo nodad
fi
exec python3 - <<'PY'
import os, socket, subprocess
def probe(source, expected):
    target = '::1' if ':' in source else '127.0.0.1'
    for port in (22,32123):
        try:
            conn = socket.create_connection((target,port),timeout=1,source_address=(source,0))
        except (ConnectionRefusedError,ConnectionResetError,TimeoutError):
            assert not expected, (source,port,'unexpected failure')
        else:
            conn.close()
            assert expected, (source,port,'unexpected connection')
if os.environ.get('BAN_MISMATCH'):
    probe('192.0.2.41',False)
    for source in ('192.0.2.42','2001:db8::42'):
        probe(source,True)
        print('PASS read-only mismatch:',source,'missing ban unchanged, existing ban preserved')
    raise SystemExit(0)
for source in ('192.0.2.8','2001:db8::8'):
    probe(source,True)
    subprocess.run(['fail2ban-client','set','sshd','banip',source],check=True)
    probe(source,False)
    probe('::1' if ':' in source else '127.0.0.1',True)
    subprocess.run(['/proc/self/fd/3','-test.run','^TestMasterFail2banChild$','-test.v'],env=dict(os.environ,XKIT_CHECK='dual'),pass_fds=(3,),check=True)
    subprocess.run(['fail2ban-client','set','sshd','unbanip',source],check=True)
    probe(source,True)
    print('PASS',source,'TCP 22+32123: open, blocked, control open, unblocked')
PY
`)
	cmd.ExtraFiles = []*os.File{exe}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/tmp", "TMPDIR=/tmp", "PYTHONDONTWRITEBYTECODE=1"}
	if activation {
		cmd.Env = append(cmd.Env, "ACTIVATION=1")
	}
	if bans {
		cmd.Env = append(cmd.Env, "BAN_MISMATCH=1")
	}
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatal(err)
	}
	want := 6
	if bans {
		want = 1
		if strings.Count(string(out), "PASS read-only mismatch:") != 2 {
			t.Fatal("missing dual family probes")
		}
	}
	if activation {
		want = 2
	}
	if strings.Count(string(out), "--- PASS: TestMasterFail2banChild ") != want {
		t.Fatal("not all isolated checks ran")
	}
}

func TestMasterFail2banChild(t *testing.T) {
	if os.Getenv("XKIT_F2B_CHILD") != "1" || os.Getppid() != 1 || os.Geteuid() != 0 {
		t.Skip("isolated namespace only")
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/run", "/var", "/etc", "/home", "/tmp"} {
		ok := false
		for _, line := range strings.Split(string(mounts), "\n") {
			if strings.Contains(line, " "+path+" ") && strings.Contains(line, " - tmpfs ") {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("missing private tmpfs %s", path)
		}
	}
	st := newAPI(t).Store
	if err := st.SetSetting("ssh_port", "32123"); err != nil {
		t.Fatal(err)
	}
	before := inspectMaster(t.Context(), st, "")
	if os.Getenv("XKIT_CHECK") == "bans" {
		if before.RepairBlock != "f2b_bans" || before.CurrentlyBanned != 3 {
			t.Fatal("fixture did not lose both bans")
		}
		after := MasterFail2ban(t.Context(), st)
		if after.Protected || after.Repairable || after.RepairBlock != "f2b_bans" || after.CurrentlyBanned != 3 {
			t.Fatal("mismatch must remain a warning without a repair offer")
		}
		return
	}
	if os.Getenv("XKIT_CHECK") == "dual" {
		if !before.Protected || before.CurrentlyBanned != 2 || len(before.report.Members) != 2 {
			t.Fatal(before.Fail2banState)
		}
		return
	}
	if os.Getenv("XKIT_CHECK") == "failed" {
		if before.RepairBlock != "f2b_action_failed" || before.Protected || before.Repairable || before.CurrentlyBanned != 2 {
			t.Fatal(before.Fail2banState)
		}
		return
	}
	if os.Getenv("XKIT_CHECK") == "pending" {
		if !before.Repairable || before.RepairBlock != "" || before.Protected || len(before.Banned) != 0 || !strings.Contains(before.Detail, "первого бана") {
			t.Fatal(before)
		}
		return
	}
	if !before.Repairable || before.RepairBlock != "" || before.Protected || len(before.Banned) != 1 || !before.report.Fallback {
		t.Fatalf("listener=%t nft=%s members=%d before: %+v", before.report.Listener, before.report.NFT, len(before.report.Members), before.Fail2banState)
	}
	err = RepairMasterFail2ban(st)
	if os.Getenv("XKIT_CHECK") == "rollback" {
		if err == nil || !strings.Contains(err.Error(), "откат проверен") {
			t.Fatalf("rollback: %v", err)
		}
		t.Log(err)
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	after := MasterFail2ban(t.Context(), st)
	if !after.Protected || after.Repairable || after.RepairBlock != "" || len(after.Banned) != 1 || after.Banned[0] != "192.0.2.3" {
		t.Fatalf("after: %+v", after)
	}
}
