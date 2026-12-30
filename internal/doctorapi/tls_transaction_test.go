package doctorapi

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Only the parent may open the worker. All service paths are private tmpfs.
func TestTLSMigrationNamespace(t *testing.T) {
	for _, tool := range []string{"unshare", "ip", "openssl", "mount", "nginx"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(err)
		}
	}
	flags := []string{"-Urmpnf", "--mount-proc", "--propagation", "private"}
	if err := exec.Command("unshare", append(flags, "true")...).Run(); err != nil {
		t.Skip(err)
	}
	body, err := os.ReadFile("renewal_lab.py")
	if err != nil {
		t.Fatal(err)
	}
	header, _, a := strings.Cut(string(body), "def run(")
	_, issue, b := strings.Cut(string(body), "# Real short-lived")
	issue, _, c := strings.Cut(issue, "requests = []")
	if !a || !b || !c {
		t.Fatal("missing lineage fixture")
	}
	cases, err := os.ReadFile("tls_transaction_lab.py")
	if err != nil {
		t.Fatal(err)
	}
	// /usr is owned by an unmapped uid in the child. Validate private copies of both package units.
	fixture := strings.ReplaceAll(renewalWorker, "/usr/lib/systemd/system", "/run/units")
	ctx, cancel := context.WithTimeout(t.Context(), 130*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unshare", append(flags, "/bin/bash", "-euc", `
 [[ $$ == 1 && $EUID == 0 && $(findmnt -no PROPAGATION /) == private ]]
 for p in /etc /var /tmp /run /root /home /usr/local;do mount -n -t tmpfs -o mode=755 none "$p";done
 cd /run;umask 022;ip link set lo up
 mkdir units; cp /usr/lib/systemd/system/certbot.{service,timer} units/
 mkdir -p bin /etc/nginx/conf.d /etc/ssl/certs /var/lib/xkit-panel /var/log/nginx /var/cache/nginx /var/lib/nginx /var/www/camo
 printf 'root:x:0:0::/:/bin/sh\n' >/etc/passwd;printf 'root:x:0:\n' >/etc/group
 printf 'user root root; pid /run/nginx.pid; events {} http { access_log off; include /etc/nginx/conf.d/*.conf; }\n' >/etc/nginx/nginx.conf
 PATH=/run/bin exec /usr/bin/python3 -IB -c "$1" "$2"
 `, "tls", header+"# Real short-lived"+issue+strings.ReplaceAll(string(cases), "/usr/lib/systemd/system", "/run/units"), fixture)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/bin", "HOME=/root", "OPENSSL_CONF=/dev/null"}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "PASS migration and recovery") {
		t.Fatalf("%v: %s", err, out)
	}
	t.Log(string(out))
}
