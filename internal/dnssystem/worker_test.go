package dnssystem

import (
	"os"
	"os/exec"
	"testing"
)

func TestDNSWorker(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("requires an unprivileged user namespace")
	}
	const script = `set -eu
umask 022
ip link set lo up
for d in /etc /var /run /tmp /usr/local /usr/lib/netplan /usr/lib/systemd/network; do [ ! -d "$d" ] || mount -t tmpfs -o mode=0755 none $d; done
mkdir -p /usr/local/lib/systemd/network
mkdir -p /etc/systemd/system/multi-user.target.wants /run/systemd/system /var/lib/xkit-panel /run/bin
touch /run/xkit-private-dns
exec /usr/bin/python3 -ISB worker_test.py -v`
	c := exec.Command("unshare", "-Urmpnf", "--mount-proc", "--propagation", "private", "sh", "-c", script)
	c.Env = []string{"PATH=/usr/sbin:/usr/bin:/bin", "LC_ALL=C"}
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Log(string(out))
}
