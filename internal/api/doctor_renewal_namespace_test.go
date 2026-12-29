package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A real authenticated POST through the router, with a disposable nginx site,
// a test CA, no outbound network and no access to the host's ACME directories.
func TestDoctorRenewalNamespace(t *testing.T) {
	const domain = "panel.example.org"
	if os.Getenv("XKIT_DOCTOR_RENEWAL_CHILD") == "1" {
		if os.Getpid() != 1 || os.Geteuid() != 0 {
			t.Fatal("missing private namespace")
		}
		if _, err := os.Stat("/run/doctor-fixture"); err != nil {
			t.Fatal("missing fixture")
		}
		isolateRestoreLock(t)
		s, owner := newAPITestServer(t)
		s.domain = domain
		s.SetAPIPrefix(nginxTestPrefix)
		preview := func() DoctorCheck {
			c := InspectMasterRenewal(t.Context(), s.apiPrefix, s.domain)
			s.offerRenewal(t.Context(), &c)
			return s.checkOnce(func() []DoctorCheck { return []DoctorCheck{c} }).Checks[0]
		}
		submit := func(c DoctorCheck, want int) {
			t.Helper()
			r := migrationRequest(`{"confirm":true,"id":"cert_renewal","key":"` + c.Key + `"}`)
			r.URL.Path = "/api/doctor/fix"
			owner(r)
			w := httptest.NewRecorder()
			s.Router().ServeHTTP(w, r)
			if w.Code != want {
				t.Fatalf("want %d got %d", want, w.Code)
			}
			if want != 202 {
				return
			}
			var receipt struct {
				ID  string
				Job string `json:"job_id"`
			}
			if json.Unmarshal(w.Body.Bytes(), &receipt) != nil || receipt.Job == "" || receipt.ID != "@doctor" {
				t.Fatal("no receipt")
			}
			deadline := time.Now().Add(20 * time.Second)
			for time.Now().Before(deadline) {
				state := migrationJobStatus(receipt.ID, receipt.Job)
				if state["done"] == true {
					if state["kind"] != "doctor" || state["status"] != "applied" {
						t.Fatal("repair failed", state["error"])
					}
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Fatal("no terminal receipt")
		}
		c := preview()
		if c.Key == "" || c.Domain != domain || !c.Fixable || c.Status != "warn" {
			t.Fatal("no matching offer", c.Detail)
		}
		release, err := panelUpdateAcquireLock()
		if err != nil {
			t.Fatal(err)
		}
		submit(c, 409)
		release()
		if _, err := os.Stat("/run/actions"); !os.IsNotExist(err) {
			t.Fatal("preview or contention contacted Certbot")
		}
		conf, err := os.ReadFile(nginxConfPath)
		if err != nil {
			t.Fatal(err)
		}
		// A different but supported site must not inherit the original consent.
		changed := strings.ReplaceAll(string(conf), "root /var/www/camo;", "root /var/www/camo-custom;")
		if changed == string(conf) {
			t.Fatal("fixture did not change")
		}
		if err := os.WriteFile(nginxConfPath, []byte(changed), 0600); err != nil {
			t.Fatal(err)
		}
		if err := s.repairMasterCheck(t.Context(), c); err == nil {
			t.Fatal("applied stale renewal offer to another vhost")
		}
		if _, err := os.Stat("/run/actions"); !os.IsNotExist(err) {
			t.Fatal("stale offer contacted Certbot")
		}
		if err := os.WriteFile(nginxConfPath, conf, 0600); err != nil {
			t.Fatal(err)
		}
		c = preview()
		submit(c, 202)
		submit(c, 409)
		if final := preview(); final.Status != "ok" || final.Domain != domain || final.Key != "" || final.Fixable {
			t.Fatal("failed verification", final.Detail)
		}
		calls, err := os.ReadFile("/run/actions")
		if err != nil || strings.Count(string(calls), "\n") != 1 || !strings.HasPrefix(string(calls), "reconfigure --cert-name "+domain+" ") {
			t.Fatal("unexpected Certbot action")
		}
		return
	}
	for _, path := range []string{"/usr/sbin/nginx", "/usr/bin/openssl", "/usr/bin/python3", "/usr/bin/certbot", "/usr/bin/systemctl"} {
		if _, err := os.Stat(path); err != nil {
			t.Skip(err)
		}
	}
	flags := []string{"-Urmpnf", "--mount-proc", "--propagation", "private"}
	if err := exec.Command("unshare", append(flags, "true")...).Run(); err != nil {
		t.Skip(err)
	}
	exe, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer exe.Close()
	fixture, err := os.ReadFile("../doctorapi/renewal_lab.py")
	if err != nil {
		t.Fatal(err)
	}
	header, _, ok := strings.Cut(string(fixture), "def run(")
	_, issue, found := strings.Cut(string(fixture), "# Real short-lived")
	issue, _, end := strings.Cut(issue, "requests = []")
	if !ok || !found || !end {
		t.Fatal("renewal fixture boundary changed")
	}
	config := strings.ReplaceAll(renderTLSVhost(t, ""), nginxTestDomain, domain)
	ctx, stop := context.WithTimeout(t.Context(), 50*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, "unshare", append(flags, "/bin/bash", "-euc", `
 [[ $$ == 1 && $EUID == 0 ]]
 for d in /etc /var /tmp /run /root /home /usr/local;do mount -n -t tmpfs -o mode=755 none "$d";done
 cd /run; umask 022; ip link set lo up
 mkdir -p bin /etc/nginx/conf.d /etc/ssl/certs /var/lib/xkit-panel /var/log/nginx /var/cache/nginx /var/lib/nginx /var/www/camo
 printf 'root:x:0:0::/:/bin/sh\n' >/etc/passwd;printf 'root:x:0:\n' >/etc/group
 printf 'user root root; pid /run/nginx.pid; events {} http { access_log off; include /etc/nginx/conf.d/*.conf; }\n' >/etc/nginx/nginx.conf
 PATH=/run/bin /usr/bin/python3 -IB -c "$1" fixture
 cp ca.pem /etc/ssl/certs/ca-certificates.crt
 for b in certbot systemctl; do mount --bind /run/bin/$b /usr/bin/$b;cmp /run/bin/$b /usr/bin/$b;done
 printf '%s' "$2" > /etc/nginx/conf.d/xkit-panel.conf
 nginx -t -q;nginx;touch /run/doctor-fixture
 exec /proc/self/fd/3 -test.run '^TestDoctorRenewalNamespace$' -test.v
 `, "doctor-fixture", header+"# Real short-lived"+issue, config)...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/bin:/sbin", "OPENSSL_CONF=/dev/null", "HOME=/root", "XKIT_DOCTOR_RENEWAL_CHILD=1"}
	cmd.ExtraFiles = []*os.File{exe}
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestDoctorRenewalNamespace") {
		t.Fatalf("%v: %s", err, out)
	}
}
