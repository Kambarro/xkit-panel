package api

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDoctorCamoPort(t *testing.T) {
	if os.Getpid() == 1 && os.Getenv("XKIT_PORT_NS") == "1" {
		current, err := os.Readlink("/proc/self/ns/net")
		if err != nil || os.Geteuid() != 0 || os.Getenv("HOST_NET") == "" || current == os.Getenv("HOST_NET") {
			t.Fatal("expected isolated network")
		}
		testCamoPortLab(t)
		return
	}
	for _, tool := range []string{"unshare", "ip", "ufw", "nginx", "openssl", "ss", "ip6tables"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " unavailable")
		}
	}
	if _, err := os.Stat("/etc/letsencrypt"); err != nil {
		t.Skip("no mount point for private /etc/letsencrypt")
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
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unshare", append(flags, "bash", "-c", `
set -euo pipefail
umask 022
[[ $$ == 1 && $EUID == 0 && -n $HOST_NET && $(readlink /proc/self/ns/net) != "$HOST_NET" ]]
[[ $(ip -o link | cut -d: -f2 | xargs) == lo ]]
for dir in /run /var /tmp /etc/ufw /etc/default /etc/nginx /etc/letsencrypt /etc/ssl; do mount -t tmpfs -o mode=755 tmpfs "$dir"; done
cd /run
mkdir -p /etc/ufw/applications.d /var/log/nginx /var/lib/nginx /var/cache/nginx /var/lib/xkit-panel /var/www/camo /etc/nginx/conf.d /etc/ssl/certs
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
printf '22000\n' >/var/lib/xkit-panel/ssh_port
printf 'XKIT site' >/var/www/camo/index.html
live=/etc/letsencrypt/live/$1
mkdir -p "$live"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=$1 \
 -addext subjectAltName=DNS:$1 -keyout "$live/privkey.pem" -out "$live/fullchain.pem"
cp "$live/fullchain.pem" /etc/ssl/certs/ca-certificates.crt
printf '%s' "$2" >/etc/nginx/conf.d/xkit-panel.conf
cat >/etc/nginx/nginx.conf <<'EOF'
user root root;
pid /run/nginx.pid;
error_log /run/error.log;
events {}
http { access_log off; include /etc/nginx/mime.types; include /etc/nginx/conf.d/*.conf; }
EOF
printf 'types { text/html html; }\n' >/etc/nginx/mime.types
printf 'server { listen 80; listen [::]:80; server_name localhost; }\n' >/etc/nginx/conf.d/default.conf
mkdir -p /var/lib/dpkg
{
 printf 'Package: nginx\nStatus: install ok installed\nVersion: 1.30.0\nMaintainer: Test <lab@example.com>\nDescription: lab\nConffiles:\n'
 for file in /etc/nginx/{nginx.conf,mime.types,conf.d/default.conf}; do
   printf ' %s %s\n' "$file" "$(md5sum "$file" | cut -d' ' -f1)"
 done
} >/var/lib/dpkg/status
/usr/sbin/nginx -c /etc/nginx/nginx.conf
export XKIT_PORT_NS=1
exec /proc/self/fd/3 -test.run '^TestDoctorCamoPort$' -test.v
`, "lab", nginxTestDomain, renderTLSVhost(t, ""))...)
	cmd.Env = []string{"HOST_NET=" + netns, "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "OPENSSL_CONF=/dev/null", "HOME=/run", "TMPDIR=/tmp"}
	cmd.ExtraFiles = []*os.File{bin}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}

func testCamoPortLab(t *testing.T) {
	d := &Server{domain: nginxTestDomain, apiPrefix: nginxTestPrefix}
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	ctx := t.Context()
	v4, v6 := "/etc/ufw/user.rules", "/etc/ufw/user6.rules"
	before := []string{read(v4), read(v6)}
	c, stamp := d.doctorCamoPort(ctx)
	if c.ID != "camo_tcp" || c.Name != "Сайт Hysteria2 · TCP 8443" || c.Status != "warn" || !c.Fixable || c.FixLabel != "Открыть порт" || stamp == "" {
		t.Fatalf("no proposal: %+v", c)
	}
	if read(v4) != before[0] || read(v6) != before[1] {
		t.Fatal("inspection wrote firewall")
	}
	if d.openCamoPort(ctx, "") == nil || d.openCamoPort(ctx, stamp+"x") == nil {
		t.Fatal("accepted missing or corrupt stamp")
	}
	cmd := func(command string, args ...string) string {
		t.Helper()
		out, err := exec.Command(command, args...).Output()
		if err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		return string(out)
	}
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(label string) {
		t.Helper()
		c, key := d.doctorCamoPort(ctx)
		if c.Status == "ok" || c.Fixable || c.FixLabel != "" || key != "" || d.openCamoPort(ctx, stamp) == nil {
			t.Fatalf("%s accepted: %+v", label, c)
		}
	}
	for name, replacement := range map[string]string{
		"/var/lib/xkit-panel/ssh_port": "8443\n",
		"/etc/ufw/applications.d/lab":  strings.Replace(read("/etc/ufw/applications.d/lab"), "1500,1501", "1500,8443", 1),
		"/etc/default/ufw":             strings.Replace(read("/etc/default/ufw"), "IPV6=yes", "IPV6=no", 1),
		"/run/nginx.pid":               "1\n",
		nginxConfPath:                  read(nginxConfPath) + "# custom\n",
	} {
		old := read(name)
		write(name, replacement)
		refused(name)
		write(name, old)
	}
	cmd("ip6tables", "-I", "ufw6-before-input", "-p", "tcp", "--dport", "8443", "-j", "DROP")
	refused("live drop")
	cmd("ip6tables", "-D", "ufw6-before-input", "-p", "tcp", "--dport", "8443", "-j", "DROP")
	cmd("iptables", "-I", "ufw-after-input", "-p", "tcp", "--dport", "8443", "-j", "DROP")
	refused("post-user drop")
	cmd("iptables", "-D", "ufw-after-input", "-p", "tcp", "--dport", "8443", "-j", "DROP")
	alt, err := net.Listen("tcp6", "[::1]:8443")
	if err != nil {
		t.Fatal(err)
	}
	refused("second listener")
	alt.Close()
	other := "/etc/nginx/conf.d/z-other.conf"
	pid := strings.TrimSpace(read("/run/nginx.pid"))
	children := "/proc/" + pid + "/task/" + pid + "/children"
	oldWorkers := read(children)
	write(other, "server { listen 9001; }\n")
	refused("pending unrelated site")
	if read(children) != oldWorkers || cmd("ss", "-Hlnt", "sport = :9001") != "" {
		t.Fatal("loaded an unrelated pending site")
	}
	write(other, "server { listen 8443 ssl; server_name other.example.com; "+
		"ssl_certificate /etc/letsencrypt/live/"+nginxTestDomain+"/fullchain.pem; "+
		"ssl_certificate_key /etc/letsencrypt/live/"+nginxTestDomain+"/privkey.pem; return 200 foreign; }\n")
	cmd("nginx", "-t")
	refused("shared nginx socket")
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, TLSClientConfig: &tls.Config{ServerName: nginxTestDomain},
	}}
	otherSite := func() string {
		t.Helper()
		req, err := http.NewRequest("GET", "https://127.0.0.2:8443/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "other.example.com"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != 200 {
			t.Fatal("vhost response", resp.StatusCode, err)
		}
		return string(body)
	}
	waitForReload := func() {
		t.Helper()
		for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
			if next := read(children); len(strings.Fields(next)) == 1 && next != oldWorkers {
				oldWorkers = next
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal("no worker rotation")
	}
	cmd("nginx", "-s", "reload")
	waitForReload()
	if otherSite() != "foreign" {
		t.Fatal("second vhost not served")
	}
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	if check, key := d.doctorCamoPort(ctx); !check.Fixable || key != stamp || otherSite() != "foreign" {
		t.Fatal("diagnosis should not reload nginx", check)
	}
	index := "/var/www/camo/index.html"
	write(index, "different site")
	if d.openCamoPort(ctx, stamp) == nil {
		t.Fatal("accepted stale site stamp")
	}
	write(index, "XKIT site")
	cmd("ufw", "allow", "from", "192.0.2.3", "to", "any", "port", "8443", "proto", "tcp")
	refused("scoped ACL")
	cmd("ufw", "delete", "allow", "from", "192.0.2.3", "to", "any", "port", "8443", "proto", "tcp")
	cmd("ufw", "deny", "8400:8500/tcp")
	refused("deny range")
	cmd("ufw", "delete", "deny", "8400:8500/tcp")
	cmd("ufw", "delete", "allow", "80/tcp")
	refused("private web")
	cmd("ufw", "prepend", "allow", "80/tcp")
	if read(v4) != before[0] || read(v6) != before[1] {
		t.Fatal("changed baseline")
	}
	if err := d.openCamoPort(ctx, stamp); err != nil {
		t.Fatal(err)
	}
	if otherSite() != "XKIT site" || len(strings.Fields(read(children))) == 0 {
		t.Fatal("opened 8443 with stale foreign vhost")
	}
	for _, worker := range strings.Fields(oldWorkers) {
		if _, err := os.Stat("/proc/" + worker); !os.IsNotExist(err) {
			t.Fatal("old worker still alive")
		}
	}
	c, key := d.doctorCamoPort(ctx)
	if c.Status != "ok" || c.Fixable || key != "" {
		t.Fatalf("post: %+v", c)
	}
	for i, f := range []string{v4, v6} {
		b := read(f)
		if strings.Count(b, "--dport 8443 -j ACCEPT") != 2 || !strings.Contains(b, "-p tcp --dport 8443 -j ACCEPT") {
			t.Fatalf("no distinct TCP and UDP: %s", f)
		}
		files, _ := filepath.Glob("/var/lib/xkit-panel/*/" + filepath.Base(f))
		if len(files) != 1 || read(files[0]) != before[i] {
			t.Fatal("no exact backup", files)
		}
		if info, e := os.Stat(files[0]); e != nil || info.Mode() != 0600 {
			t.Fatal("backup permissions")
		}
	}

	cmd("ufw", "--force", "delete", "allow", "8443/tcp")
	oldWorkers = read(children)
	cmd("kill", "-STOP", pid)
	err = d.openCamoPort(ctx, stamp)
	if err == nil || read(v4) != before[0] || read(v6) != before[1] || read(children) != oldWorkers {
		t.Fatal("accepted reload without worker turnover")
	}
	cmd("kill", "-CONT", pid)
	waitForReload()
	const action = "b.set_rule(r.dup_rule(), allow_reload=False)"
	source := camoPortScript
	// Stall the next site check after a real, visible IPv4 write. An independent
	// process must still be locked out when compensation removes that rule.
	const stall = `if not v:
                require(file(users[0]) == after and len(live(b, False)) == len(active[0]) + 1)
                def stall_check():
                    Path('/run/v4-written').touch()
                    subprocess.run(['sleep', '60'], check=True)
                globals()['site'] = stall_check`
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
	camoPortScript = strings.Replace(source, action, action+"\n            "+stall, 1)
	camoPortScript = strings.Replace(camoPortScript, undo, undo+"\n            "+checkLock, 1)
	result, _ := d.camoPort(ctx, stamp)
	camoPortScript = source
	if _, err := os.Stat("/run/v4-written"); err != nil {
		t.Fatal("did not reach stall after IPv4")
	}
	if read(v4) != before[0] || read(v6) != before[1] ||
		strings.Contains(cmd("iptables", "-S", "ufw-user-input"), "-p tcp -m tcp --dport 8443") ||
		strings.Contains(cmd("ip6tables", "-S", "ufw6-user-input"), "-p tcp -m tcp --dport 8443") {
		t.Fatalf("timeout left a public rule, result=%q", result)
	}
	if _, err := os.Stat("/run/rollback-locked"); err != nil || result != "restored" {
		t.Fatalf("timeout rollback not verified under lock: %q, %v", result, err)
	}
	for _, tc := range []struct{ name, inject, want string }{
		{"partial IPv4", `if not v: raise RuntimeError()`, "restored"},
		{"after both", `if v: raise RuntimeError()`, "restored"},
		{"missing IPv6 effect", `if v: subprocess.check_call([b.ip6tables, '-D', 'ufw6-user-input', '-p', 'tcp', '--dport', '8443', '-j', 'ACCEPT'])`, "restored"},
		{"foreign marker", `if v:
                users[v].write_bytes(after.replace(r.comment.encode(), b'61646d696e'))
                raise RuntimeError()`, "manual"},
	} {
		t.Log(tc.name)
		camoPortScript = strings.Replace(source, action, action+"\n            "+tc.inject, 1)
		if camoPortScript == source {
			t.Fatal("missing fault injection point")
		}
		result, _ := d.camoPort(ctx, stamp)
		if result != tc.want {
			t.Fatalf("%s: got %q", tc.name, result)
		}
		camoPortScript = source
		if read(v4) != before[0] || strings.Contains(cmd("iptables", "-S", "ufw-user-input"), "-p tcp -m tcp --dport 8443") {
			t.Fatal("IPv4 rollback")
		}
		if result == "manual" {
			if !strings.Contains(read(v6), "comment=61646d696e\n-A ufw6-user-input -p tcp --dport 8443") {
				t.Fatal("removed foreign rule")
			}
		} else if read(v6) != before[1] || strings.Contains(cmd("ip6tables", "-S", "ufw6-user-input"), "-p tcp -m tcp --dport 8443") {
			t.Fatal("IPv6 rollback")
		}
	}
	refused("partial allow")
	cmd("ufw", "--force", "disable")
	if c, key := d.doctorCamoPort(ctx); c.Status != "info" || key != "" || c.Fixable || d.openCamoPort(ctx, stamp) == nil || !strings.Contains(cmd("ufw", "status"), "inactive") {
		t.Fatal("disabled firewall", c)
	}
}
