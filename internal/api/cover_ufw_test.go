package api

import (
	"context"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCoverUFW(t *testing.T) {
	if os.Getpid() == 1 && os.Getenv("XKIT_COVER_UFW_NS") == "1" {
		current, err := os.Readlink("/proc/self/ns/net")
		if err != nil || os.Geteuid() != 0 || os.Getenv("HOST_NET") == "" || current == os.Getenv("HOST_NET") {
			t.Fatal("expected isolated network")
		}
		testCoverUFWLab(t)
		return
	}
	for _, tool := range []string{"unshare", "ip", "ufw", "nginx", "ss", "ip6tables"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " unavailable")
		}
	}
	flags := []string{"-Urmpnf", "--mount-proc", "--propagation", "private"}
	if err := exec.Command("unshare", append(flags, "true")...).Run(); err != nil {
		t.Skip("no private namespaces")
	}
	netns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	bin, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer bin.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unshare", append(flags, "bash", "-c", `
set -euo pipefail
umask 022
[[ $$ == 1 && $EUID == 0 && -n $HOST_NET && $(readlink /proc/self/ns/net) != "$HOST_NET" ]]
[[ $(ip -o link | cut -d: -f2 | xargs) == lo ]]
for dir in /run /var /tmp /etc/ufw /etc/default /etc/nginx /etc/ssl; do mount -t tmpfs -o mode=755 tmpfs "$dir"; done
cd /run
mkdir -p /etc/ufw/applications.d /var/lib/xkit-panel /var/log/nginx /var/lib/nginx /var/cache/nginx
printf 'user root root; pid /run/nginx.pid; error_log /run/error.log; events {} http { access_log off; server { listen 18443; } }\n' >/etc/nginx/nginx.conf
ip link set lo up
printf 'IPV6=yes\nDEFAULT_INPUT_POLICY=DROP\nDEFAULT_OUTPUT_POLICY=ACCEPT\nDEFAULT_FORWARD_POLICY=DROP\nDEFAULT_APPLICATION_POLICY=SKIP\nMANAGE_BUILTINS=no\nIPT_SYSCTL=/etc/ufw/sysctl.conf\nIPT_MODULES=\n' >/etc/default/ufw
cp /usr/share/ufw/iptables/*.rules /etc/ufw/
cp /usr/share/ufw/{after.init,before.init} /etc/ufw/
: >/etc/ufw/sysctl.conf
printf 'ENABLED=yes\nLOGLEVEL=low\n' >/etc/ufw/ufw.conf
printf '[ispmanager]\ntitle=Lab\ndescription=Lab profile\nports=1500,1501/tcp|5353/udp|5500:5510/tcp\n' >/etc/ufw/applications.d/lab
/lib/ufw/ufw-init start
ufw allow 80/tcp
ufw allow 443
ufw allow 22/tcp
ufw allow from 192.0.2.1 to any port 22000 proto tcp comment XKIT:ssh
ufw allow ispmanager comment 'admin  lab   profile'
ufw allow 8443/udp comment hy2
# Initialize the same log chains as subsequent ufw delete commands.
ufw reload
printf '22000\n' >/var/lib/xkit-panel/ssh_port
export XKIT_COVER_UFW_NS=1
exec /proc/self/fd/3 -test.run '^TestCoverUFW$' -test.v
`, "lab")...)
	cmd.Env = []string{"HOST_NET=" + netns, "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/run", "TMPDIR=/tmp"}
	cmd.ExtraFiles = []*os.File{bin}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func testCoverUFWLab(t *testing.T) {
	ctx := t.Context()
	s := &Server{store: openTestStore(t)}
	const port = 18443
	const v4, v6 = "/etc/ufw/user.rules", "/etc/ufw/user6.rules"
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	cmd := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.Command(name, args...).Output()
		if err != nil {
			t.Fatal(name, args, err)
		}
		return string(out)
	}
	ufw := func(args string) { t.Helper(); cmd("ufw", strings.Fields(args)...) }
	snapshot := func() [4]string { return [4]string{read(v4), read(v6), cmd("iptables", "-S"), cmd("ip6tables", "-S")} }
	same := func(want [4]string) {
		t.Helper()
		if snapshot() != want {
			t.Fatal("changed saved or active rules")
		}
	}
	check := func(p int, want, owner string) string {
		t.Helper()
		got, key, id := s.inspectCoverUFW(ctx, p)
		if got != want || owner != id || (key == "") != (want == "off" || want == "unknown") {
			t.Fatalf("TCP %d got %q key=%q owner=%q; want %q %q", p, got, key, id, want, owner)
		}
		return key
	}
	apply := func(p int, enable bool, key, owner string, ok bool) {
		t.Helper()
		err := s.applyCoverUFW(ctx, p, enable, key, owner)
		if (err == nil) != ok {
			t.Fatalf("TCP %d enable=%t want success=%t: %v", p, enable, ok, err)
		}
	}
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	first, second := newCoverOwner(), newCoverOwner()
	if id, err := hex.DecodeString(first); err != nil || len(id) != 16 || first != strings.ToLower(first) || second == first {
		t.Fatal("owner collision")
	}
	baseline := snapshot()
	k := check(port, "missing", "")
	apply(port, true, "", first, false)
	apply(port, true, k+"x", first, false)
	apply(port, true, k, strings.Repeat("A", 32), false)
	apply(port, true, k, "", false)
	apply(8443, true, k, first, false)
	same(baseline)
	// The listener is provisioned after confirmation but before the firewall change.
	cmd("nginx", "-c", "/etc/nginx/nginx.conf")
	if check(port, "missing", "") != k {
		t.Fatal("nginx changed UFW stamp")
	}
	for name, replacement := range map[string]string{
		"/run/nginx.pid":               "1\n",
		"/var/lib/xkit-panel/ssh_port": "18443\n",
		"/etc/ufw/applications.d/lab":  strings.Replace(read("/etc/ufw/applications.d/lab"), "1500,1501", "1500,18443", 1),
		"/etc/default/ufw":             strings.Replace(read("/etc/default/ufw"), "IPV6=yes", "IPV6=no", 1),
		v4:                             read(v4) + "# drift\n",
	} {
		saved := read(name)
		write(name, replacement)
		check(port, "unknown", "")
		apply(port, true, k, first, false)
		if read(name) != replacement {
			t.Fatal("overwrote", name)
		}
		write(name, saved)
	}
	ufw("delete allow 80/tcp")
	check(port, "unknown", "")
	apply(port, true, k, first, false)
	ufw("prepend allow 80/tcp")
	same(baseline)
	apply(port, true, k, first, true)
	for i, f := range []string{v4, v6} {
		files, err := filepath.Glob("/var/lib/xkit-panel/*/" + filepath.Base(f))
		if err != nil || len(files) != 1 || read(files[0]) != baseline[i] {
			t.Fatal("missing exact backup", files)
		}
		if info, err := os.Stat(files[0]); err != nil || info.Mode() != 0600 {
			t.Fatal("backup permissions")
		}
	}
	opened := snapshot()
	for i, table := range opened[2:] {
		if strings.Contains(table, "-p tcp -m tcp --dport 18443 -j ACCEPT") != (i == 0) || !strings.Contains(table, "-p udp -m udp --dport 8443 -j ACCEPT") {
			t.Fatal("family", i)
		}
	}
	key := check(port, "owned", first)
	if opened[1] != baseline[1] || opened[3] != baseline[3] {
		t.Fatal("IPv6 changed without a listener")
	}
	for i, f := range []string{v4} {
		marker := hex.EncodeToString([]byte("XKIT:cover:" + first))
		write(f, strings.Replace(opened[i], marker, marker+"a", 1))
		check(port, "unknown", "")
		apply(port, false, key, first, false)
		write(f, opened[i])
	}
	apply(port, true, key, first, true)
	apply(port, true, key, second, false)
	apply(port, false, key, second, false)
	apply(port, false, k, first, false)
	same(opened)
	const action = `current.set_rule(r.dup_rule(), allow_reload=False)`
	inject := func(p int, enable bool, stamp, id, code string) {
		t.Helper()
		original := coverUFWScript
		defer func() { coverUFWScript = original }()
		coverUFWScript = strings.Replace(original, action, action+"\n            "+code, 1)
		if original == coverUFWScript {
			t.Fatal("fault not injected")
		}
		err := s.applyCoverUFW(ctx, p, enable, stamp, id)
		if err == nil || !strings.Contains(err.Error(), "Прежние правила UFW подтверждены") {
			t.Fatal("rollback not verified:", err)
		}
	}
	other := check(8443, "missing", "")
	apply(8443, true, other, first, false)
	inject(8443, true, other, second, `raise RuntimeError()`)
	same(opened)
	apply(8443, true, other, second, true)
	both := snapshot()
	apply(port, false, key, first, false)
	same(both)
	key = check(port, "owned", first)
	check(8443, "owned", second)
	// Delete a non-tail rule; compensation must preserve its position.
	inject(port, false, key, first, `raise RuntimeError()`)
	same(both)
	apply(port, false, key, first, true)
	check(port, "missing", "")
	// A changed admin policy must not be overwritten even to restore an old allow.
	old := read("/etc/ufw/before.rules")
	source := coverUFWScript
	coverUFWScript = strings.Replace(source, action, action+`
            if not v:
                path = root / 'before.rules'
                path.write_bytes(file(path) + b'# admin edit\n')
                raise RuntimeError()`, 1)
	err := s.applyCoverUFW(ctx, 8443, false, check(8443, "owned", second), second)
	coverUFWScript = source
	if err == nil || !strings.Contains(err.Error(), "вручную") || read("/etc/ufw/before.rules") != old+"# admin edit\n" {
		t.Fatal("undetected admin change", err)
	}
	write("/etc/ufw/before.rules", old)
	same(baseline)
	for _, code := range []string{`raise RuntimeError()`, `if not v: subprocess.check_call([current.iptables, '-D', 'ufw-user-input', '-p', 'tcp', '--dport', target, '-j', 'ACCEPT'])`} {
		inject(port, true, k, first, code)
		same(baseline)
	}
	for _, marker := range []string{"XKIT:camo-hy2-Ab01zZ", "XKIT:camo-hy2:0123456789abcdef01234567"} {
		ufw("allow 8443/tcp comment " + marker)
		old := snapshot()
		key := check(8443, "legacy", marker)
		apply(8443, true, key, first, false)
		apply(8443, false, key, first, false)
		same(old)
		for _, code := range []string{`if not v: raise RuntimeError()`, `if v: raise RuntimeError()`} {
			inject(8443, false, key, marker, code)
			same(old)
		}
		apply(8443, false, key, marker, true)
		same(baseline)
	}
	for _, tc := range []struct{ rule, state string }{
		{"allow 18443/tcp comment admin", "allowed"},
		{"allow 18443", "allowed"},
		{"allow 18443/tcp comment XKIT:ssh-fallback-x", "unknown"},
		{"allow 18443/tcp comment XKIT:cover:bad", "unknown"},
		{"allow 18443/tcp comment XKIT:camo-hy2-Ab01zZ", "unknown"},
		{"allow from 192.0.2.3 to any port 18443 proto tcp", "unknown"},
		{"deny 18400:18500/tcp", "unknown"},
		{"allow 18443,18444/tcp", "unknown"},
	} {
		ufw(tc.rule)
		admin := snapshot()
		key := check(port, tc.state, "")
		apply(port, true, k, first, false)
		apply(port, false, key, first, false)
		same(admin)
		ufw("delete " + tc.rule)
		same(baseline)
	}
	for _, p := range []int{-1, 0, 22, 80, 443, 8080, 8081, 62789, 65536, 22000, 1500, 5501} {
		check(p, "unknown", "")
	}
	for _, p := range []string{"18443", "bad", "22000"} {
		if err := s.store.SetSetting("ssh_port", p); err != nil {
			t.Fatal(err)
		}
		if p != "22000" {
			check(port, "unknown", "")
		}
		apply(port, true, k, first, false)
	}
	key = check(port, "missing", "")
	write("/var/lib/xkit-panel/ssh_port", "18443\n")
	check(port, "unknown", "")
	apply(port, true, key, first, false)
	write("/var/lib/xkit-panel/ssh_port", "22000\n")
	alt, err := net.Listen("tcp6", "[::1]:18443")
	if err != nil {
		t.Fatal(err)
	}
	check(port, "unknown", "")
	apply(port, true, key, first, false)
	alt.Close()
	cmd("ip6tables", "-I", "ufw6-before-input", "-p", "tcp", "--dport", "18443", "-j", "DROP")
	check(port, "unknown", "")
	apply(port, true, key, first, false)
	cmd("ip6tables", "-D", "ufw6-before-input", "-p", "tcp", "--dport", "18443", "-j", "DROP")
	cmd("iptables", "-I", "ufw-after-input", "-p", "tcp", "--dport", "18443", "-j", "DROP")
	check(port, "unknown", "")
	apply(port, true, key, first, false)
	cmd("iptables", "-D", "ufw-after-input", "-p", "tcp", "--dport", "18443", "-j", "DROP")
	same(baseline)
	// Cancel after a real IPv4 write; a separate process must be locked out during undo.
	original := coverUFWScript
	defer func() { coverUFWScript = original }()
	coverUFWScript = strings.Replace(original, action, action+`
            if not v:
                require(file(users[0]) == after and len(live(current, False)) == len(active[0]) + 1)
                Path('/run/v4-written').touch()
                subprocess.run(['sleep', '60'], check=True)`, 1)
	const undo = `current.set_rule(r, allow_reload=False)`
	const checkLock = `subprocess.check_call(['/usr/bin/python3', '-IB', '-c', '''
import fcntl
from pathlib import Path
with open('/run/ufw.lock', 'rb+') as f:
    try:
        fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        Path('/run/rollback-locked').touch()
'''])`
	coverUFWScript = strings.Replace(coverUFWScript, undo, undo+"\n            "+checkLock, 1)
	timeout, cancel := context.WithTimeout(ctx, 4*time.Second)
	err = s.applyCoverUFW(timeout, port, true, key, first)
	cancel()
	if err == nil || !strings.Contains(err.Error(), "Прежние правила UFW подтверждены") {
		t.Fatal("timeout:", err)
	}
	read("/run/v4-written")
	read("/run/rollback-locked")
	same(baseline)
	coverUFWScript = strings.Replace(original, action, action+`
            if not v:
                users[v].write_bytes(after.replace(r.comment.encode(), b'61646d696e'))
                raise RuntimeError()`, 1)
	err = s.applyCoverUFW(ctx, port, true, key, first)
	if err == nil || !strings.Contains(err.Error(), "вручную") || read(v6) != baseline[1] || !strings.Contains(read(v4), "comment=61646d696e\n-A ufw-user-input -p tcp --dport 18443") {
		t.Fatal("removed foreign rule", err)
	}
	coverUFWScript = original
	check(port, "unknown", "")
	ufw("--force disable")
	check(port, "off", "")
	apply(port, true, key, first, false)
	if !strings.Contains(cmd("ufw", "status"), "inactive") {
		t.Fatal("changed disabled UFW")
	}
}
