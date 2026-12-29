package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/store"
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
mkdir -p /run/bin
cat >/run/bin/sshd <<'SSH'
#!/bin/sh
printf 'port 22000\nport 22\n'
SSH
cat >/run/bin/systemctl <<'UNIT'
#!/bin/sh
case "$1:$2" in
 show:nginx) printf 'LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=%s\nFragmentPath=/usr/lib/systemd/system/nginx.service\nDropInPaths=\nNeedDaemonReload=no\n' "$(cat /run/nginx.pid)";;
 reload:nginx) exec /usr/sbin/nginx -s reload;;
 *) exit 1;;
esac
UNIT
chmod 700 /run/bin/*
ip addr add 192.0.2.44/32 dev lo
export PATH=/run/bin:$PATH XKIT_DB=/run/panel.db XKIT_PORT_NS=1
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
	// A valid website, active UFW and even an existing UDP rule do not imply
	// a request to publish another public endpoint.
	st, err := store.Open("/run/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err = st.SetSetting("ssh_port", "22000"); err != nil {
		t.Fatal(err)
	}
	s := NewServer(st, startHy2SubServerXray(t), "lab", nginxTestDomain)
	s.apiPrefix = nginxTestPrefix
	read := func(name string) string {
		b, e := os.ReadFile(name)
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	snapshot := func() string { return read("/etc/ufw/user.rules") + read("/etc/ufw/user6.rules") + read(nginxConfPath) }
	before := snapshot()
	for _, mode := range []string{"none", "disabled", "enabled", "custom"} {
		if mode != "none" {
			ib := store.Inbound{Tag: "h2", Protocol: "hysteria2", Network: "hysteria", Security: "tls", Enabled: mode != "disabled", Listen: "0.0.0.0", Port: 8443, Settings: "{}", Stream: "{}"}
			if mode == "custom" {
				ib.Port = 10443
			}
			if err := st.UpsertInbound(ib); err != nil {
				t.Fatal(err)
			}
		}
		if rows := s.doctorCoverChecks(t.Context()); len(rows) != 0 {
			t.Fatalf("%s: public site not requested: %+v", mode, rows)
		}
		if snapshot() != before {
			t.Fatal("inspection changed system state")
		}
	}
	if err := st.DeleteInbound("h2"); err != nil {
		t.Fatal(err)
	}
	testCoverTogether(t, s)
}

// Exercise the real firewall, TLS renderer and Xray with both default and
// non-default ports. The second site's lifetime must not depend on the first.
func testCoverTogether(t *testing.T, s *Server) {
	ctx := t.Context()
	if err := s.store.SetSetting("expert_mode", "1"); err != nil {
		t.Fatal(err)
	}
	sites := coverRegistry{}
	cert, key := testCertPEM(t)
	certJSON, _ := json.Marshal([]string{cert})
	keyJSON, _ := json.Marshal([]string{key})
	for _, port := range []int{8443, 10443} {
		tag := "site-" + strconv.Itoa(port)
		ib := store.Inbound{Tag: tag, Protocol: "hysteria2", Network: "hysteria", Security: "tls", Enabled: true, Listen: "0.0.0.0", Port: port, Settings: `{"version":2,"clients":[]}`,
			Stream: fmt.Sprintf(`{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2},"tlsSettings":{"serverName":"test.local","alpn":["h3"],"certificates":[{"certificate":%s,"key":%s}]}}`, certJSON, keyJSON)}
		if err := s.store.UpsertInbound(ib); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.syncHysteria2Access(ctx, &ib); err != nil {
			t.Fatal(err)
		}
		addr := "192.0.2.44:" + strconv.Itoa(port)
		if conn, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			conn.Close()
			t.Fatal("premature public listener")
		}
		plan := s.coverPlan(ctx, tag, sites)
		if !plan.Available || plan.State != "off" {
			t.Fatalf("port %d: unavailable, live=%t web=%s firewall=%s", port, plan.Live, plan.Web, plan.Firewall)
		}
		release, err := panelUpdateAcquireLock()
		if err != nil {
			t.Fatal(err)
		}
		err = s.enableCover(ctx, sites, plan)
		release()
		if err != nil {
			t.Fatalf("enable %d: %v", port, err)
		}
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if st, _, id := s.inspectCoverUFW(ctx, port); st != "owned" || id != sites[tag].Rule {
			t.Fatal("public rule not verified")
		}
	}
	rows := s.doctorCoverChecks(ctx)
	if len(rows) != 2 || rows[0].Status != "ok" || rows[1].Status != "ok" {
		t.Fatal("expected two verified sites")
	}
	// Simulate a missing rule without changing the configured site. Repair
	// must pin the current nginx configuration and retire old workers first.
	before := coverWorkers(coverPID(), time.Time{})
	if err := exec.Command("ufw", "delete", "allow", "from", "0.0.0.0/0", "to", "any", "port", "10443", "proto", "tcp").Run(); err != nil {
		t.Fatal(err)
	}
	rows = s.doctorCoverChecks(ctx)
	if len(rows) != 2 || rows[0].Fixable || !rows[1].Fixable || rows[1].ID != "camo_tcp:10443" {
		t.Fatal("wrong repair scope")
	}
	release, err := panelUpdateAcquireLock()
	if err != nil {
		t.Fatal(err)
	}
	err = s.repairMasterCheck(ctx, rows[1])
	release()
	if err != nil || before == "" || before == coverWorkers(coverPID(), time.Time{}) {
		t.Fatalf("unverified nginx generation: %v", err)
	}
	for _, port := range []int{8443, 10443} {
		tag := "site-" + strconv.Itoa(port)
		ib, err := s.store.GetInbound(tag)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.withdrawCover(ctx, ib); err != nil {
			t.Fatalf("withdraw %d: %v", port, err)
		}
		if st, _, _ := s.inspectCoverUFW(ctx, port); st != "missing" {
			t.Fatal("TCP still open")
		}
		if conn, err := net.DialTimeout("tcp", "192.0.2.44:"+strconv.Itoa(port), time.Second); err == nil {
			conn.Close()
			t.Fatal("public listener remains")
		}
		conn, err := net.DialTimeout("tcp", "127.0.0.1:8443", time.Second)
		if err != nil {
			t.Fatal("local TLS lost")
		}
		conn.Close()
		if port == 8443 {
			if rows = s.doctorCoverChecks(ctx); len(rows) != 1 || rows[0].ID != "camo_tcp:10443" || rows[0].Status != "ok" {
				t.Fatal("other site lost")
			}
		}
	}
	if err := exec.Command("iptables", "-C", "ufw-user-input", "-p", "udp", "--dport", "8443", "-j", "ACCEPT").Run(); err != nil {
		t.Fatal("UDP changed")
	}
}
