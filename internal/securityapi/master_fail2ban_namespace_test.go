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
from pathlib import Path
files = {
  "/tmp/bin/nft": "#!/bin/sh\nif [ \"$*\" = '-j -f -' ] && [ -f /run/fail-first-change ]; then\n rm /run/fail-first-change\n /usr/sbin/nft \"$@\" || exit 99\n : >/run/applied\n exit 1\nfi\nexec /usr/sbin/nft \"$@\"\n",
  "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\nsshd:x:65534:65534:sshd:/run/sshd:/bin/false\n",
  "/etc/group": "root:x:0:\nsshd:x:65534:\n",
  "/etc/services": "ssh 22/tcp\n",
  "/etc/protocols": "tcp 6 TCP\nudp 17 UDP\nicmp 1 ICMP\n",
  "/etc/ssh/sshd_config": "Port 22\nPort 32123\nListenAddress 127.0.0.1\nHostKey /run/test_host\nPidFile /run/sshd.pid\nPasswordAuthentication no\nUsePAM no\n",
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
for path,text in files.items():
 p=Path(path);p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text)
PY
chmod 0700 /tmp/bin/*
export PATH=/tmp/bin:$PATH
ssh-keygen -q -t ed25519 -N '' -f /run/test_host
/usr/sbin/sshd -f /etc/ssh/sshd_config -E /var/log/sshd.log
ss -H -ltnp
fail2ban-client -t
fail2ban-client -x start
export XKIT_F2B_CHILD=1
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
`)
	cmd.ExtraFiles = []*os.File{exe}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/tmp", "TMPDIR=/tmp", "PYTHONDONTWRITEBYTECODE=1"}
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatal(err)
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
	before := MasterFail2ban(t.Context(), st)
	if os.Getenv("XKIT_CHECK") == "pending" {
		if !before.Repairable || before.Protected || len(before.Banned) != 0 || !strings.Contains(before.Detail, "первого бана") {
			t.Fatal(before)
		}
		return
	}
	if !before.Repairable || before.Protected || len(before.Banned) != 1 {
		t.Fatalf("before: %+v", before)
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
	if !after.Protected || after.Repairable || len(after.Banned) != 1 || after.Banned[0] != "192.0.2.3" {
		t.Fatalf("after: %+v", after)
	}
}
