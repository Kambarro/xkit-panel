//go:build linux

package api

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/panelupdate"
)

func TestCoverNginx(t *testing.T) {
	if os.Getpid() == 1 && os.Getenv("XKIT_COVER_NS") == "1" {
		testCoverLab(t)
		return
	}
	for _, b := range []string{"nginx", "ip", "ss", "openssl", "dpkg-query", "unshare"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip(err)
		}
	}
	flags := []string{"-Urnmpf", "--mount-proc", "--propagation", "private"}
	if err := exec.Command("unshare", append(flags, "true")...).Run(); err != nil {
		t.Skip(err)
	}
	bin, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer bin.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
	defer cancel()
	for _, config := range []string{insertTGWebBlock(renderTLSVhost(t, "1"), "mytg"), nginxInstall(t)} {
		cmd := exec.CommandContext(ctx, "unshare", append(flags, "/bin/bash", "-euc", `
 [[ $$ == 1 && $EUID == 0 ]]
 for d in /etc /var /run /tmp /home; do mount -t tmpfs -o mode=0755 none "$d"; done
 cd /run;umask 022; ip link set lo up; ip addr add 192.0.2.44/32 dev lo
 live=/etc/letsencrypt/live/$1
 mkdir -p bin "$live" /etc/nginx/conf.d /var/log/nginx /var/cache/nginx /var/lib/nginx /var/www/camo /var/lib/dpkg
 printf 'root:x:0:0::/:/bin/sh\n' >/etc/passwd;printf 'root:x:0:\n' >/etc/group
 printf 'expected' >/var/www/camo/index.html
 printf '%s' "$2" >/etc/nginx/conf.d/xkit-panel.conf
 printf 'user root root; pid /run/nginx.pid; error_log /run/error.log; events {} http { access_log off; include /etc/nginx/mime.types; include /etc/nginx/conf.d/*.conf; }\n' >/etc/nginx/nginx.conf
 printf 'types { text/html html; }\n' >/etc/nginx/mime.types
 printf 'server { listen 80; listen [::]:80; server_name localhost; }\n' >/etc/nginx/conf.d/default.conf
 {
 printf 'Package: nginx\nStatus: install ok installed\nVersion: 1.30.0\nMaintainer: Test <lab@example.com>\nDescription: lab\nConffiles:\n'
 for f in /etc/nginx/{nginx.conf,mime.types,conf.d/default.conf};do printf ' %s %s\n' "$f" "$(md5sum "$f"|cut -d' ' -f1)";done
 } >/var/lib/dpkg/status
 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=lab -addext basicConstraints=critical,CA:TRUE -keyout ca.key -out ca.pem
 for n in 1 2;do
 openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=$1 -keyout key$n -out leaf.csr
 printf 'subjectAltName=DNS:%s\n' "$1" >ext
 openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -set_serial $n -extfile ext -out cert$n
 done
 mv key1 "$live/privkey.pem";mv cert1 "$live/fullchain.pem"; mv key2 cert2 "$live/"
 ln -s "$(command -v ss)" bin/ss-real
 printf '#!/bin/sh\nread pid </run/nginx.pid\nprintf "LoadState=loaded\\nActiveState=active\\nSubState=running\\nMainPID=%%s\\nFragmentPath=/usr/lib/systemd/system/nginx.service\\nDropInPaths=\\nNeedDaemonReload=no\\n" "$pid"\n' >bin/systemctl; chmod 755 bin/systemctl
 export PATH=/run/bin:$PATH XKIT_COVER_NS=1 XKIT_DB=/run/panel.db SSL_CERT_FILE=/run/ca.pem
 /usr/sbin/nginx
 exec /proc/self/fd/3 -test.run '^TestCoverNginx$' -test.v
 `, "lab", nginxTestDomain, config)...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/bin:/sbin", "LC_ALL=C", "HOME=/run", "OPENSSL_CONF=/dev/null"}
		cmd.ExtraFiles = []*os.File{bin}
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestCoverNginx") {
			t.Fatalf("namespace %v: %s", err, out)
		}
	}
}

func testCoverLab(t *testing.T) {
	ctx := t.Context()
	s := &Server{domain: nginxTestDomain, apiPrefix: nginxTestPrefix}
	const a = "0123456789abcdef0123456789abcdef"
	const b = "1123456789abcdef0123456789abcdef"
	const path = "/etc/nginx/conf.d/xkit-cover-8443.conf"
	read := func(p string) string {
		t.Helper()
		d, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		return string(d)
	}
	write := func(p, v string) {
		t.Helper()
		if e := os.WriteFile(p, []byte(v), 0600); e != nil {
			t.Fatal(e)
		}
	}
	rm := func(p string) {
		t.Helper()
		if e := os.Remove(p); e != nil {
			t.Fatal(e)
		}
	}
	expect := func(port int, state string) string {
		t.Helper()
		st, k := s.inspectCoverNginx(ctx, port)
		if st != state || (state == "unknown") != (k == "") {
			t.Fatalf("%d: want %s, got %s", port, state, st)
		}
		return k
	}
	orig := read(nginxConfPath)
	if strings.Contains(orig, "    listen 8443 ssl;") {
		unlock, err := panelupdate.AcquireJob(os.Getenv("XKIT_DB"))
		if err != nil {
			t.Fatal(err)
		}
		defer unlock()
		if s.applyCoverNginx(ctx, 8443, false, expect(8443, "legacy"), a) == nil || s.coverNginxOwner(8443) != "" || read(nginxConfPath) != orig {
			t.Fatal("legacy vhost changed")
		}
		return
	}
	key := expect(8443, "absent")
	if err := os.Mkdir("/var/www/camo-custom", 0755); err != nil {
		t.Fatal(err)
	}
	write("/var/www/camo-custom/index.html", "not active")
	expect(8443, "unknown")
	rm("/var/www/camo-custom/index.html")
	rm("/var/www/camo-custom")
	ln, e := net.Listen("tcp4", "192.0.2.44:8443")
	if e != nil {
		t.Fatal(e)
	}
	expect(8443, "unknown")
	ln.Close()
	udp, e := net.ListenPacket("udp4", ":8443")
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	if s.applyCoverNginx(ctx, 8443, true, key, a) == nil {
		t.Fatal("unlocked apply")
	}
	unlock, err := panelupdate.AcquireJob(os.Getenv("XKIT_DB"))
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if s.applyCoverNginx(ctx, 8443, true, key+"x", a) == nil || s.applyCoverNginx(ctx, 8443, true, key, "bad") == nil {
		t.Fatal("invalid proposal")
	}
	pending := "/etc/nginx/conf.d/extra.conf"
	write(pending, "server { listen 80; server_name other.example.com; }")
	expect(8443, "unknown")
	if s.applyCoverNginx(ctx, 8443, true, key, a) == nil {
		t.Fatal("pending config loaded")
	}
	rm(pending)
	// Fail verification only after real nginx has opened the candidate socket.
	write("/run/bin/ss", `#!/bin/sh
out=$(ss-real "$@") || exit 1
case "$out" in *192.0.2.44:18005*) : >/run/injected; exit 1;; esac
printf '%s\n' "$out"
`)
	if err := os.Chmod("/run/bin/ss", 0700); err != nil {
		t.Fatal(err)
	}
	if e := s.applyCoverNginx(ctx, 18005, true, expect(18005, "absent"), b); e == nil || !strings.Contains(e.Error(), "восстановлена") {
		t.Fatal("rollback", e)
	}
	rm("/run/injected")
	rm("/run/bin/ss")
	expect(18005, "absent")
	if err := s.applyCoverNginx(ctx, 8443, true, key, a); err != nil {
		t.Fatal(err)
	}
	stamp := expect(8443, "ready")
	if s.coverNginxOwner(8443) != a || read(nginxConfPath) != orig {
		t.Fatal("ownership or main site changed")
	}
	if s.applyCoverNginx(ctx, 8443, false, stamp, b) == nil {
		t.Fatal("wrong owner accepted")
	}
	client := http.Client{Timeout: time.Second * 2, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{ServerName: nginxTestDomain}}}
	probe := func(port int, uri, body string) {
		t.Helper()
		req, _ := http.NewRequest("GET", "https://192.0.2.44:"+strconv.Itoa(port)+uri, nil)
		req.Host = "other.example.com"
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, _ := io.ReadAll(res.Body)
		if body != "" && (res.StatusCode != 200 || string(data) != body) || body == "" && res.StatusCode != 404 && res.StatusCode != 403 {
			t.Fatalf("%s: %d", uri, res.StatusCode)
		}
	}
	probe(8443, "/", "expected")
	for _, u := range []string{nginxTestPrefix + "/api/health", nginxTestPrefix + "/", "/sub/key", "/s1234567890ab/key", "/mytg/", "/api/health"} {
		probe(8443, u, "")
	}
	for _, p := range []int{443, 8081, 8080, 65536, -1} {
		expect(p, "unknown")
	}
	if err := s.applyCoverNginx(ctx, 18004, true, expect(18004, "absent"), b); err != nil {
		t.Fatal(err)
	}
	if expect(8443, "ready") != stamp || s.coverNginxOwner(8443) != a {
		t.Fatal("unstable ownership")
	}
	probe(18004, "/", "expected")
	if checks, _ := s.doctorWebHealth(ctx); checks[0].Status != "ok" || checks[1].Status != "ok" {
		t.Fatal(checks)
	}
	if !masterRenewalVhost(nginxConfPath, nginxTestPrefix, nginxTestDomain) {
		t.Fatal("renewal rejected with managed sites")
	}
	saved := read(path)
	write(path, saved+"# custom\n")
	expect(8443, "unknown")
	if s.coverNginxOwner(8443) != "" || s.applyCoverNginx(ctx, 8443, false, stamp, a) == nil {
		t.Fatal("changed site accepted")
	}
	if masterRenewalVhost(nginxConfPath, nginxTestPrefix, nginxTestDomain) {
		t.Fatal("renewal accepted foreign cover")
	}
	write(path, saved)
	expect(8443, "unknown") // valid but not yet loaded
	reload := func() {
		t.Helper()
		if err := exec.Command("nginx", "-s", "reload").Run(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(350 * time.Millisecond)
	}
	reload()
	expect(8443, "ready")
	const cert = "/etc/letsencrypt/live/" + nginxTestDomain + "/"
	for source, target := range map[string]string{"cert2": "fullchain.pem", "key2": "privkey.pem"} {
		if err := os.Rename(cert+source, cert+target); err != nil {
			t.Fatal(err)
		}
	}
	expect(8443, "unknown")
	reload()
	if expect(8443, "ready") != stamp {
		t.Fatal("renewal changed ownership")
	}
	const dir = "/var/www/camo-custom"
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	write(dir+"/index.html", "custom")
	if err := os.Symlink("/etc/passwd", dir+"/file.txt"); err != nil {
		t.Fatal(err)
	}
	write(nginxConfPath, strings.ReplaceAll(orig, "root /var/www/camo;", "root /var/www/camo-custom;"))
	reload()
	probe(8443, "/", "custom")
	probe(8443, "/file.txt", "")
	if expect(8443, "ready") != stamp {
		t.Fatal("root changed ownership")
	}
	// Fail after live withdrawal and demand both the same owner and the site back.
	write("/run/bin/ss", `#!/bin/sh
out=$(ss-real "$@") || exit 1
if [ "$1" = "-Hlnptu" ]; then
 case "$out" in *192.0.2.44:8443*) ;; *) : >/run/injected; exit 1;; esac
fi
printf '%s\n' "$out"
`)
	if err := os.Chmod("/run/bin/ss", 0700); err != nil {
		t.Fatal(err)
	}
	if e := s.applyCoverNginx(ctx, 8443, false, stamp, a); e == nil || !strings.Contains(e.Error(), "восстановлена") {
		t.Fatal("disable rollback", e)
	}
	rm("/run/injected")
	rm("/run/bin/ss")
	if expect(8443, "ready") != stamp || s.coverNginxOwner(8443) != a || read(path) != saved {
		t.Fatal("ownership lost after rollback")
	}
	probe(8443, "/", "custom")
	if err := s.applyCoverNginx(ctx, 8443, false, stamp, a); err != nil {
		t.Fatal(err)
	}
	expect(8443, "absent")
	probe(18004, "/", "custom")
	if err := s.applyCoverNginx(ctx, 18004, false, expect(18004, "ready"), b); err != nil {
		t.Fatal(err)
	}
	if s.coverNginxOwner(8443) != "" {
		t.Fatal("stale owner")
	}
}
