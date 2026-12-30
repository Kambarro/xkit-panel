package doctorapi

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestRenewalInput(t *testing.T) {
	for _, name := range []string{"192.0.2.1", "::1", "bad;host.example", "bad..example", "-a.example", "example.org\n", "/path", "x.*.com", "EXAMPLE.COM"} {
		check := InspectRenewal(t.Context(), name)
		site := RenewalSite{Stamp: strings.Repeat("a", 64)}
		if check.ID != "cert_renewal" || check.Fixable || check.Status != "unknown" || check.Detail == "" ||
			site.Plan(t.Context(), name, &check) == nil || site.Apply(t.Context(), name, func(context.Context, Check) error { return nil }) == nil {
			t.Errorf("invalid domain %q: %+v", name, check)
		}
	}
}

func TestRenewalWaitForCancellation(t *testing.T) {
	if testing.Short() {
		t.Skip("waits through the former 12-second hard kill deadline")
	}
	if _, err := os.Stat("/usr/bin/python3"); err != nil {
		t.Skip(err)
	}
	// Simulate a delayed worker. Killing only Python releases the caller's lock
	// before the separate Certbot session has been reaped.
	original := renewalWorker
	defer func() { renewalWorker = original }()
	ready := t.TempDir() + "/ready"
	renewalWorker = fmt.Sprintf(`
import pathlib, signal, sys, time
def cancel(*_):
    time.sleep(13)
    print('error:cleanup complete')
    sys.exit(1)
signal.signal(signal.SIGTERM, cancel)
pathlib.Path(%q).touch()
time.sleep(20)
`, ready)
	// Cancel only after Python has installed its handler, even on a busy runner.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(ready); err == nil {
				cancel()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	site := RenewalSite{Stamp: strings.Repeat("a", 64)}
	if err := site.Apply(ctx, "panel.example.org", func(context.Context, Check) error { return nil }); err == nil || err.Error() != "cleanup complete" {
		t.Fatalf("returned without worker confirmation: %v", err)
	}
}

func TestRenewalNamespace(t *testing.T) {
	for _, tool := range []string{"unshare", "ip", "mount", "python3", "openssl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " unavailable")
		}
	}
	flags := []string{"-Urmpnf", "--mount-proc", "--propagation", "private"}
	if out, err := exec.Command("unshare", append(flags, "true")...).CombinedOutput(); err != nil {
		t.Skipf("no namespaces: %s", out)
	}
	worker := renewalWorker
	lab, err := os.ReadFile("renewal_lab.py")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 130*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unshare", append(flags, "/bin/sh", "-ec", `
 for d in /etc /var /run /tmp /root; do mount -t tmpfs -o mode=0755 none "$d"; done
 umask 022
 ip link set lo up
 cd /run
 mkdir bin
 ln -s /usr/bin/openssl bin/openssl
 export PATH=/run/bin
 exec /usr/bin/python3 -IB -c "$1" "$2"
 `, "renewal-test", string(lab), string(worker))...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/bin", "HOME=/root", "OPENSSL_CONF=/dev/null", "SSL_CERT_FILE=/run/ca.pem"}
	if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Fatalf("%v: %s", err, out)
	}
}
