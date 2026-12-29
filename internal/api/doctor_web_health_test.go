//go:build linux

package api

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/panelupdate"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
)

func TestDoctorWebHealthSockets(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(bin+"/ss", []byte("#!/bin/sh\nif [ \"$2\" = 'sport = :8081' ] && [ -n \"$PLAIN\" ]; then printf '%s' \"$PLAIN\"; else printf '%s' \"$SOCKETS\"; fi\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	const tls = "LISTEN 0 511 0.0.0.0:8443 *:* users:((\"nginx\",pid=22,fd=5),(\"nginx\",pid=2,fd=5))\n"
	const plain = "LISTEN 0 511 127.0.0.1:8081 *:* users:((\"nginx\",pid=2,fd=6))\n"
	const api = "LISTEN 0 511 127.0.0.1:62789 *:* users:((\"xray\",pid=2,fd=7))\n"
	for _, tc := range []struct {
		public bool // matches the vhost, not a port-wide default
		addr   string
		want   bool
	}{
		{false, "127.0.0.1", true}, {false, "0.0.0.0", false},
		{true, "127.0.0.1", false}, {true, "0.0.0.0", true},
	} {
		t.Setenv("PLAIN", plain)
		w := webSite{pid: "2", conf: "    listen 127.0.0.1:8443 ssl;\n"}
		if tc.public {
			w.conf += "    listen 8443 ssl;\n"
		}
		t.Setenv("SOCKETS", strings.Replace(tls, "0.0.0.0", tc.addr, 1))
		if w.ownsSockets(t.Context()) != tc.want {
			t.Errorf("public=%v, addr=%s", tc.public, tc.addr)
		}
	}
	for _, tc := range []struct {
		port, sockets string
		want          bool
	}{
		{"8443", tls, false},
		{"8443", strings.Replace(tls, "0.0.0.0", "127.0.0.1", 1), true},
		{"8443", tls + strings.Replace(tls, "0.0.0.0", "[::]", 1), false},
		{"8081", plain, true},
		{"8081", plain + strings.Replace(plain, "127.0.0.1", "0.0.0.0", 1), false},
		{"62789", api + api, true},
		{"62789", "", false},
		{"62789", api + strings.Replace(api, "pid=2,", "pid=22,", 1), false},
		{"62789", strings.Replace(api, "pid=2,", `pid=2,fd=7),("other",pid=22,`, 1), false},
	} {
		t.Setenv("PLAIN", "")
		t.Setenv("SOCKETS", tc.sockets)
		if webSocket(t.Context(), "2", tc.port) != tc.want {
			t.Errorf("unexpected ownership for %q", tc.sockets)
		}
	}
}

func TestDoctorWebHealth(t *testing.T) {
	if os.Getpid() == 1 && os.Getenv("XKIT_DOCTOR_WEB_NS") == "1" {
		testDoctorWebHealth(t)
		return
	}
	for _, tool := range []string{"unshare", "ip", "mount", "nginx", "openssl", "ss"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " unavailable")
		}
	}
	flags := []string{"-Urmpnf", "--mount-proc", "--propagation", "private"}
	if err := exec.Command("unshare", append(flags, "true")...).Run(); err != nil {
		t.Skip("namespaces unavailable")
	}
	bin, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer bin.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 85*time.Second)
	defer cancel()
	installer, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	extract := func(marker string) string {
		_, rest, ok := strings.Cut(string(installer), marker+"\n")
		block, _, end := strings.Cut(rest, "\nXEOF")
		if !ok || !end {
			t.Fatal("installer fixture missing")
		}
		return block + "\n"
	}
	config := extract(`cat > "$XRAY_DIR/config.json" << XEOF`)
	unit := extract(`cat > /etc/systemd/system/xray.service << 'XEOF'`)
	cmd := exec.CommandContext(ctx, "unshare", append(flags, "/bin/sh", "-ec", `
 ip link set lo up
 for dir in /etc /var /run /tmp /home /usr/local/etc; do mount -t tmpfs -o mode=0755 none "$dir"; done
 umask 077
 cd /run
 cert=/etc/letsencrypt/live/$1
 mkdir -p bin "$cert" /etc/nginx/conf.d /var/log/nginx /var/cache/nginx /var/lib/nginx /var/www/camo /usr/local/etc/xray
 printf 'root:x:0:0::/:/bin/sh\n' >/etc/passwd
 printf 'root:x:0:\n' >/etc/group
 # Numeric VLESS fallback destinations use localhost, not a literal IP.
 printf '127.0.0.1 localhost\n' >/etc/hosts
 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=$1 -addext subjectAltName=DNS:$1 -keyout "$cert/privkey.pem" -out "$cert/fullchain.pem" 2>/dev/null
 printf 'Expected site' >/var/www/camo/index.html
 printf 'user root root; pid /run/nginx.pid; error_log /run/error.log; events {} http { access_log off; include /etc/nginx/conf.d/*.conf; }\n' >/etc/nginx/nginx.conf
 printf '%s' "$2" >/etc/nginx/conf.d/xkit-panel.conf
 mkdir -p /etc/systemd/system
 printf '%s' "$3" >/run/config.template
 printf '%s' "$4" >/etc/systemd/system/xray.service
 ln -s "$(command -v nginx)" bin/nginx
 ln -s "$(command -v ss)" bin/real-ss
 export PATH=/run/bin XKIT_DOCTOR_WEB_NS=1 XKIT_DB=/run/panel.db SSL_CERT_FILE="$cert/fullchain.pem"
 nginx
 exec /proc/self/fd/3 -test.run '^TestDoctorWebHealth$' -test.v
 `, "lab", nginxTestDomain, nginxInstall(t), config, unit)...)
	cmd.ExtraFiles = []*os.File{bin}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/run", "OPENSSL_CONF=/dev/null"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("namespace: %v: %s", err, out)
	} else {
		t.Logf("%s", out)
	}
}

func testDoctorWebHealth(t *testing.T) {
	ctx := t.Context()
	release, err := panelupdate.AcquireJob(os.Getenv("XKIT_DB"))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("/run/bin/ss", `#!/bin/sh
set -eu
real-ss "$@"
if [ "$2" = 'sport = :62789' ] && [ -f /run/foreign ]; then
  read old </run/foreign
  read current </run/xray.pid
  if [ "$old" != "$current" ]; then
    printf 'LISTEN 0 511 127.0.0.1:62789 *:* users:(("foreign",pid=1,fd=5))\n'
  fi
fi
`)
	if err := os.Chmod("/run/bin/ss", 0700); err != nil {
		t.Fatal(err)
	}
	write("/run/bin/systemctl", `#!/bin/sh
set -eu
case "$1" in
 show)
   if [ "$2" = nginx ]; then unit=/usr/lib/systemd/system/nginx.service; else unit=/etc/systemd/system/xray.service; fi
   [ -f /run/$2.pid ] || exit 1
   read pid </run/$2.pid
   printf 'LoadState=loaded\nActiveState=active\nSubState=running\nMainPID=%s\nFragmentPath=%s\nDropInPaths=\nNeedDaemonReload=no\n' "$pid" "$unit"
   ;;
 reload) [ "$2" = nginx ]; echo reload >>/run/calls; if [ -f /run/stopped ]; then read worker </run/stopped; kill -CONT "$worker"; fi; nginx -s reload
 if [ -e /run/replace ]; then echo '# concurrent operator edit' >>/etc/nginx/conf.d/xkit-panel.conf; exit 1; fi
 [ ! -e /run/fail ] ;;
 try-restart|finish)
   [ "$2" = xray ]; read pid </run/xray.pid
   [ ! -e /run/recovered ] || exit 1
   if [ "$1" = try-restart ] && [ -e /run/disconnect ]; then
     ( /bin/sleep 0.3; exec systemctl finish xray ) </dev/null >/dev/null 2>&1 &
     : >/run/accepted
     /bin/sleep 0.1
     exit 1
   fi
   kill -KILL "$pid"; /bin/sleep 0.1
   /usr/local/bin/xray run -config /usr/local/etc/xray/config.json >/dev/null 2>&1 &
   echo $! >/run/xray.pid
   if [ -f /run/foreign ]; then
     for i in 1 2 3 4 5 6 7 8 9 10; do
       case "$(real-ss -Hlnpt 'sport = :62789')" in *"pid=$!,"*) exit 0;; esac
       /bin/sleep 0.1
     done
     exit 1
   fi
   ;;
 *) exit 1 ;;
esac
`)
	if err := os.Chmod("/run/bin/systemctl", 0700); err != nil {
		t.Fatal(err)
	}
	health := &Server{domain: nginxTestDomain, apiPrefix: nginxTestPrefix}
	const extra = "/etc/nginx/conf.d/extra.conf"
	write(extra, "  # listen localhost:110;\nserver { listen 80; } # listen 8081;\n")
	if health.webSite(ctx) == nil {
		t.Fatal("commented listeners blocked diagnosis")
	}
	for _, conf := range []string{
		`server { set $marker " #"; listen 8080-8082; }`,
		`server { set $marker a#b; listen "8081"; }`,
		"server { listen # listen 80;\n 8081; }",
	} {
		write(extra, conf)
		if exec.CommandContext(ctx, "nginx", "-t").Run() != nil || health.webSite(ctx) != nil {
			t.Fatalf("expected a valid but conflicting vhost: %s", conf)
		}
	}
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	checks, stamps := health.doctorWebHealth(ctx)
	if len(checks) != 3 || checks[0].ID != "nginx_config" || !checks[0].Fixable || checks[0].Status != "warn" || checks[1].ID != "nginx_response" || checks[1].Status != "ok" || checks[2].ID != "xray_response" || checks[2].Fixable || len(stamps) != 1 {
		t.Fatalf("checks: %+v", checks)
	}
	id := "nginx_config"
	stamp := stamps[id]
	if stamp == "" || strings.Contains(stamp, nginxTestPrefix) || health.repairWebHealth(ctx, id, "wrong") == nil {
		t.Fatal("stamp not enforced")
	}
	old, _, _ := panelNginxFile(nginxConfPath)
	write(nginxConfPath, old+"# custom\n")
	if _, stamps := health.doctorWebHealth(ctx); len(stamps) != 0 || health.repairWebHealth(ctx, id, stamp) == nil {
		t.Fatal("foreign vhost eligible")
	}
	write(nginxConfPath, old)
	write(nginxConfPath+".doctor.bak", "foreign backup")
	if _, offers := health.doctorWebHealth(ctx); len(offers) > 0 {
		t.Fatal("unusable backup offered")
	}
	if err := os.Remove(nginxConfPath + ".doctor.bak"); err != nil {
		t.Fatal(err)
	}
	write("/run/replace", "")
	if err := health.repairWebHealth(ctx, id, stamp); err == nil || !strings.Contains(err.Error(), "вручную") {
		t.Fatal("concurrent write not reported")
	}
	if got, _, _ := panelNginxFile(nginxConfPath); !strings.HasSuffix(got, "# concurrent operator edit\n") {
		t.Fatal("overwrote concurrent edit")
	}
	if err := os.Remove("/run/replace"); err != nil {
		t.Fatal(err)
	}
	write(nginxConfPath, old)
	write("/run/fail", "")
	if err := health.repairWebHealth(ctx, id, stamp); err == nil {
		t.Fatal("failed reload accepted")
	}
	if got, _, _ := panelNginxFile(nginxConfPath); got != old {
		t.Fatal("failed reload: vhost not restored")
	}
	if err := os.Remove("/run/fail"); err != nil {
		t.Fatal(err)
	}
	_, stamps = health.doctorWebHealth(ctx)
	if err := health.repairWebHealth(ctx, id, stamps[id]); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(old, "127.0.0.1:8081;", "127.0.0.1:8081 bind;", 1)
	if got, _, _ := panelNginxFile(nginxConfPath); got != want {
		t.Fatal("unexpected vhost change")
	}
	if checks, stamps := health.doctorWebHealth(ctx); checks[0].Status != "ok" || len(stamps) != 0 {
		t.Fatal("repeated repair")
	}
	if b, m, e := panelNginxFile(nginxConfPath + ".doctor.bak"); e != nil || b != old || m != 0600 {
		t.Fatal("backup missing")
	}
	write("/etc/nginx/conf.d/conflict.conf", "server { listen 8080-8082; }")
	if c, offers := health.doctorWebHealth(ctx); len(offers) != 0 || c[0].Status != "info" {
		t.Fatal("wildcard range ignored")
	}
	if err := os.Remove("/etc/nginx/conf.d/conflict.conf"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	pid := webServicePID(ctx, "nginx")
	children, err := os.ReadFile("/proc/" + pid + "/task/" + pid + "/children")
	if err != nil {
		t.Fatal(err)
	}
	worker, err := strconv.Atoi(strings.TrimSpace(string(children)))
	if err != nil || worker < 2 {
		t.Fatal("missing sole worker")
	}
	if err := syscall.Kill(worker, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	write("/run/stopped", strconv.Itoa(worker)+"\n")
	started := time.Now()
	checks, stamps = health.doctorWebHealth(ctx)
	if time.Since(started) < 2*time.Second || len(stamps) != 1 || !checks[1].Fixable || checks[1].Status != "error" || checks[2].Fixable {
		t.Fatalf("silent workers: %+v", checks)
	}
	if err := health.repairWebHealth(ctx, "nginx_response", stamps["nginx_response"]); err != nil {
		t.Fatal(err)
	}
	if c, offers := health.doctorWebHealth(ctx); len(offers) != 0 || c[1].Status != "ok" {
		t.Fatal("worker recovery not verified")
	}
	for _, dest := range []string{"127.0.0.1:8443", "127.0.0.1:9443"} {
		t.Run("realXray-"+dest, func(t *testing.T) {
			if _, err := os.Stat("/usr/local/bin/xray"); err != nil {
				t.Skip("no Xray binary")
			}
			template, err := os.ReadFile("/run/config.template")
			if err != nil {
				t.Fatal(err)
			}
			config := strings.NewReplacer("$DOMAIN", nginxTestDomain, "$PRIV", anchorPrivKey, "$SID", anchorShortID).Replace(string(template))
			config = strings.Replace(config, "127.0.0.1:8443", dest, 1)
			write(masterConfigPath, config)
			x := exec.Command("/usr/local/bin/xray", "run", "-config", masterConfigPath)
			if err := x.Start(); err != nil {
				t.Fatal(err)
			}
			write("/run/xray.pid", strconv.Itoa(x.Process.Pid)+"\n")
			client, err := xray.Dial("127.0.0.1:62789")
			if err != nil {
				t.Fatal("test Xray gRPC unavailable")
			}
			defer client.Close()
			health.xray = client
			health.store = testStoreAPI(t)
			health.ctrl = balancer.NewController(health.store, client)
			if err := health.realityAnchorAPI().EnsureAnchorDB(); err != nil {
				t.Fatal(err)
			}
			if dest == "127.0.0.1:9443" {
				req, _ := http.NewRequestWithContext(ctx, "GET", "/", nil)
				if err := health.ensureDispatcher(req); err != nil {
					t.Fatal("fixture dispatcher setup failed")
				}
			}
			if err := health.store.UpsertClient(store.Client{Email: "testuser@example.com", Enabled: true, UUID: newUUID(), SubID: "synthetic"}); err != nil {
				t.Fatal(err)
			}
			if c, offers := health.doctorWebHealth(ctx); c[2].Status != "ok" || len(offers) != 0 {
				t.Fatalf("healthy Xray: %+v", c)
			}
			if err := x.Process.Signal(syscall.SIGSTOP); err != nil {
				t.Fatal(err)
			}
			write(masterConfigPath, strings.Replace(config, dest, "127.0.0.1:9999", 1))
			if c, offers := health.doctorWebHealth(ctx); c[2].Fixable || len(offers) != 0 {
				t.Fatal("unsupported target eligible")
			}
			write(masterConfigPath, config)
			write(nginxConfPath, want+"# custom\n")
			if c, offers := health.doctorWebHealth(ctx); c[2].Fixable || len(offers) != 0 {
				t.Fatal("nginx unknown must not trigger Xray restart")
			}
			write(nginxConfPath, want)
			c, offers, w := health.inspectWebHealth(ctx)
			if !c[2].Fixable || c[2].Status != "error" || len(offers) != 1 {
				t.Fatalf("hung Xray: %+v", c)
			}
			if dest == "127.0.0.1:8443" {
				// The same process can recover after inspection without changing its stamp.
				if x.Process.Signal(syscall.SIGCONT) != nil || health.webXrayReply(ctx, w) != siteOK {
					t.Fatal("fixture did not resume")
				}
				write("/run/recovered", "")
				if pid, e := health.tryRestartWebXray(ctx, w, offers["xray_response"]); pid != "" || e != errWebChanged {
					t.Error("attempted to restart a recovered core")
				}
				if os.Remove("/run/recovered") != nil || x.Process.Signal(syscall.SIGSTOP) != nil {
					t.Fatal("cannot suspend fixture")
				}
			}
			if e := health.repairWebHealth(ctx, "xray_response", offers["xray_response"]); e != nil {
				t.Fatal(e)
			}
			if c, offers := health.doctorWebHealth(ctx); c[2].Status != "ok" || len(offers) != 0 || !health.fleetMasterReady(ctx) {
				t.Fatal("Xray not recovered")
			}
			if health.webXrayConfig() == nil {
				t.Fatal("recovery silently changed REALITY")
			}
			pid := webServicePID(ctx, "xray")
			current, err := strconv.Atoi(pid)
			if err != nil || current < 2 || current == x.Process.Pid {
				t.Fatal("no replacement process")
			}
			stamp := w.xrayStamp(pid, health.webXrayConfig())
			if err := syscall.Kill(current, syscall.SIGSTOP); err != nil {
				t.Fatal(err)
			}
			if dest == "127.0.0.1:8443" {
				write("/run/foreign", pid+"\n")
				before := client.Handler
				e := health.restartWebXray(ctx, w, stamp)
				if e != errWebManual || client.Handler != before {
					t.Error("reconnected despite foreign API listener")
				}
				if webSocket(ctx, webServicePID(ctx, "xray"), "62789") {
					t.Fatal("foreign socket fixture missing")
				}
				if err := os.Remove("/run/foreign"); err != nil {
					t.Fatal(err)
				}
			} else {
				write("/run/disconnect", "")
				job, cancel := context.WithCancel(ctx)
				defer cancel()
				go func() {
					for job.Err() == nil {
						if _, err := os.Stat("/run/accepted"); err == nil {
							cancel()
							return
						}
						time.Sleep(10 * time.Millisecond)
					}
				}()
				if e := health.restartWebXray(job, w, stamp); e != errWebManual || job.Err() == nil {
					t.Fatal("lost systemd reply not reported")
				}
			}
			current, err = strconv.Atoi(webServicePID(ctx, "xray"))
			if err != nil || current < 2 || strconv.Itoa(current) == pid {
				t.Fatal("returned before the accepted restart completed")
			}
			if dest == "127.0.0.1:9443" && (!health.fleetMasterReady(ctx) || health.webXrayReply(ctx, w) != siteOK) {
				t.Fatal("cancellation lost dispatcher or users")
			}
			if err := syscall.Kill(current, syscall.SIGKILL); err != nil {
				t.Fatal(err)
			}
			_ = x.Wait()
			time.Sleep(150 * time.Millisecond)
		})
	}
}
