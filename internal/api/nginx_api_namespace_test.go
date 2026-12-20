//go:build linux

package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestNginxAPINamespace(t *testing.T) {
	if os.Getpid() == 1 && os.Getenv("XKIT_NGINX_NS") == "1" {
		testNginxPreWebroot(t)
		return
	}
	for _, name := range []string{"unshare", "ip", "mount", "nginx", "openssl"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skip(name + " unavailable")
		}
	}
	flags := []string{"-Urnmpf", "--mount-proc", "--propagation", "private"}
	if out, err := exec.Command("unshare", append(flags, "true")...).CombinedOutput(); err != nil {
		t.Skipf("no namespaces: %s", out)
	}
	// The Go test binary may itself live under /tmp, hidden by the mounts.
	bin, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer bin.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unshare", append(flags, "/bin/sh", "-ec", `
ip link set lo up
umask 022
for dir in /etc /run /var /tmp; do mount -t tmpfs -o mode=0755 none "$dir"; done
cd /run
live=/etc/letsencrypt/live/$1
mkdir -p bin "$live" /etc/nginx /var/log/nginx /var/cache/nginx /var/lib/nginx
printf 'root:x:0:0::/:/bin/sh\n' >/etc/passwd
printf 'root:x:0:\n' >/etc/group
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=lab \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -keyout ca.key -out ca.crt
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=$1 -keyout "$live/privkey.pem" -out leaf.csr
printf 'subjectAltName=DNS:%s\n' "$1" >ext
openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -extfile ext -out "$live/fullchain.pem"
cat >/etc/nginx/nginx.conf <<'EOF'
user root root;
pid /run/nginx.pid;
error_log /run/error.log;
events {}
http { access_log off; include /run/*.conf; }
EOF
printf '%s' "$2" >xkit-panel.conf
ln -s "$(command -v nginx)" bin/nginx
export PATH=/run/bin XKIT_NGINX_NS=1
nginx -t
nginx
exec /proc/self/fd/3 -test.run '^TestNginxAPINamespace$' -test.v
`, "lab", nginxTestDomain, nginxPreWebroot(nginxLegacy()))...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/run", "OPENSSL_CONF=/dev/null"}
	cmd.ExtraFiles = []*os.File{bin}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	t.Logf("%s", out)
}

func testNginxPreWebroot(t *testing.T) {
	const path = "xkit-panel.conf"
	old := nginxPreWebroot(nginxLegacy())
	_, html, _ := strings.Cut(old, "return 200 '")
	html, _, _ = strings.Cut(html, "';")
	roots := x509.NewCertPool()
	if ca, err := os.ReadFile("ca.crt"); err != nil || !roots.AppendCertsFromPEM(ca) {
		t.Fatal("missing test CA", err)
	}
	client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: nginxTestDomain},
	}}
	// A successful signal is not proof that the new workers are serving requests.
	check := func(route string, code int, body, marker string) {
		t.Helper()
		typ := "application/json"
		if code == 200 {
			typ = "text/html"
		}
		for _, base := range []string{"https://127.0.0.1:8443", "http://127.0.0.1:8081"} {
			deadline := time.Now().Add(4 * time.Second)
			for {
				req, _ := http.NewRequest("GET", base+nginxTestPrefix+route, nil)
				req.Host = nginxTestDomain
				res, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(res.Body)
				res.Body.Close()
				if err == nil && res.StatusCode == code && string(got) == body && res.Header.Get("Content-Type") == typ && res.Header.Get("X-Origin") == marker {
					t.Log(base, route, code, typ, marker)
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("%s%s: %s %v %q: %v", base, route, res.Status, res.Header, got, err)
				}
				time.Sleep(30 * time.Millisecond)
			}
		}
	}
	const badGateway = `{"error":"Bad Gateway"}`
	check("/api/nodes", 200, html, "")
	nginx := func(args ...string) error {
		out, err := exec.Command("nginx", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("nginx %v: %w: %s", args, err, out)
		}
		return nil
	}
	const failReload = "reload reported failure"
	for _, failure := range []string{failReload, "bad_directive", ""} {
		t.Logf("migration: injected failure=%q", failure)
		err := migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, func(args ...string) error {
			conf, _, err := panelNginxFile(path)
			if err != nil {
				t.Fatal(err)
			}
			switch strings.Join(args, " ") {
			case "nginx -t":
				if failure == "bad_directive" && conf != old {
					if err := os.WriteFile("bad.conf", []byte("bad_directive;"), 0600); err != nil {
						t.Fatal(err)
					}
					defer os.Remove("bad.conf")
				}
				return nginx("-t")
			case "systemctl reload nginx":
				if err := nginx("-s", "reload"); err != nil {
					t.Fatal(err)
				}
				if failure == failReload && conf != old {
					check("/api/nodes", 502, badGateway, "")
					return errors.New(failReload)
				}
				return nil
			default:
				t.Fatalf("unexpected command %v", args)
				return nil
			}
		})
		if failure == "" {
			if err != nil {
				t.Fatal(err)
			}
			break
		}
		if err == nil || !strings.Contains(err.Error(), "возвращён прежний") || !strings.Contains(err.Error(), failure) {
			t.Fatalf("%s: %v", failure, err)
		}
		if conf, _, e := panelNginxFile(path); e != nil || conf != old {
			t.Fatal("original not restored", e)
		}
		check("/api/nodes", 200, html, "")
	}
	noCommand := func(args ...string) error { t.Fatalf("unexpected command %v", args); return nil }
	if err := migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, noCommand); err != nil {
		t.Fatal(err)
	}
	check("/api/nodes", 502, badGateway, "")
	check("/login", 200, html, "")

	ln, err := net.Listen("tcp", "127.0.0.1:8080")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/stall") {
			time.Sleep(500 * time.Millisecond)
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Origin", "panel")
		if strings.HasSuffix(r.URL.Path, "/504") {
			w.WriteHeader(504)
		} else {
			w.WriteHeader(502)
		}
		io.WriteString(w, `{"error":"from panel"}`)
	})}
	go srv.Serve(ln)
	defer srv.Close()
	for _, code := range []int{502, 504} {
		check(fmt.Sprintf("/api/%d", code), code, `{"error":"from panel"}`, "panel")
		check(fmt.Sprintf("/ui/%d", code), 200, html, "")
	}
	// Only shorten the timeout for the stalled upstream fixture.
	conf, mode, err := panelNginxFile(path)
	if err != nil {
		t.Fatal(err)
	}
	short := strings.ReplaceAll(conf, "proxy_read_timeout 300s;", "proxy_read_timeout 100ms;")
	if err := os.WriteFile(path, []byte(short), mode); err != nil {
		t.Fatal(err)
	}
	if err := nginx("-s", "reload"); err != nil {
		t.Fatal(err)
	}
	check("/api/stall", 504, `{"error":"Gateway Timeout"}`, "")
	check("/ui/stall", 200, html, "")
	// This timeout edit makes the live config custom, even with an applied marker.
	for range 2 {
		if err := migrateNginxAPI(path, nginxTestPrefix, nginxTestDomain, noCommand); !errors.Is(err, errUnknownNginx) {
			t.Fatalf("custom timeout accepted: %v", err)
		}
	}
	if got, _, err := panelNginxFile(path); err != nil || got != short {
		t.Fatal("custom config changed", err)
	}
}
