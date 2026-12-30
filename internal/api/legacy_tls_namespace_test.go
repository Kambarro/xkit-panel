package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

const legacyTLSDomain = "panel.example.org"
const legacyTLSIndex = "<html>legacy TLS fixture</html>\n"
const legacyTLSHealth = `{"panel":"ok","domain":"panel.example.org"}`

// Real owner session, Doctor, worker and nginx. Loopback forwarding stands in
// for Xray; health, systemd and Certbot are local doubles, never a public ACME test.
func TestLegacyTLSNamespace(t *testing.T) {
	if os.Getenv("XKIT_LEGACY_TLS_CHILD") == "1" {
		if os.Getpid() != 1 || os.Geteuid() != 0 {
			t.Fatal("missing private namespace")
		}
		if _, err := os.Stat("/run/legacy-tls-ready"); err != nil {
			t.Fatal(err)
		}
		if scenario := os.Getenv("TLS_FINAL_CHECK"); scenario != "" {
			legacyTLSFinalCheck(t, scenario)
		} else {
			legacyTLSOwnerFlow(t)
		}
		return
	}
	runLegacyTLS(t, legacyTLSCertbot, "")
}

// Exercise the packaged CLI and storage in the very same private mount as the
// owner flow. No client can connect to ACME, not even on loopback.
func TestLegacyTLSRealCertbotNamespace(t *testing.T) {
	version, err := exec.Command("/usr/bin/python3", "-IB", "-c", "from importlib.metadata import version;print(version('certbot'))").Output()
	if err != nil || strings.TrimSpace(string(version)) != "4.0.0" {
		t.Skip("requires packaged Certbot 4.0.0 internals")
	}
	runLegacyTLS(t, legacyTLSOffline, "")
}

const legacyTLSOffline = `#!/usr/bin/python3 -I
import sys
from pathlib import Path

def deny(event, args):
    if event == 'socket.connect':
        raise AssertionError('unexpected network call')

sys.addaudithook(deny)
from certbot._internal import main
from certbot._internal.plugins.webroot import Authenticator
class OfflineClient:
    def __init__(self, config, auth, installer):
        assert config.dry_run and config.server == 'https://acme-staging-v02.api.letsencrypt.org/directory'
        assert isinstance(auth, Authenticator) and installer is None

    def obtain_certificate(self, names, old):
        assert names == ['panel.example.org'] and old is None
        staging = Path('/etc/letsencrypt/accounts/acme-staging-v02.api.letsencrypt.org')
        staging.mkdir(parents=True, exist_ok=True)
        (staging / 'probe').write_text('offline')
        live = Path('/etc/letsencrypt/live/panel.example.org')
        return (live/'cert.pem').read_bytes(), (live/'chain.pem').read_bytes(), None, None

main._init_le_client = OfflineClient
assert sys.argv[1] == 'reconfigure'
assert main.main(sys.argv[1:]) is None
Path('/run/actions').write_text('reconfigure\n')
`

func TestLegacyTLSFinalCheck(t *testing.T) {
	for _, scenario := range []string{"inspect", "plan", "cancel", "vote-timer", "vote-proof", "vote-hook", "vote-chain", "vote-inspect", "success"} {
		t.Run(scenario, func(t *testing.T) { runLegacyTLS(t, legacyTLSCertbot, scenario) })
	}
}

func runLegacyTLS(t *testing.T, client, scenario string) {
	t.Helper()
	for _, p := range []string{"/usr/sbin/nginx", "/usr/bin/openssl", "/usr/bin/python3", "/usr/bin/certbot", "/usr/bin/systemctl", "/usr/bin/ss"} {
		if _, err := os.Stat(p); err != nil {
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
	conf := nginxPreWebroot(strings.ReplaceAll(renderTLSVhost(t, ""), nginxTestDomain, legacyTLSDomain))
	if strings.Contains(conf, "acme-challenge") || strings.Count(conf, "listen 127.0.0.1:8081 bind;") != 1 {
		t.Fatal("not the legacy pre-webroot template with a bound fallback")
	}
	// Reuse the canonical Certbot archive, live symlinks and disposable CA.
	fixture, err := os.ReadFile("../doctorapi/renewal_lab.py")
	if err != nil {
		t.Fatal(err)
	}
	header, _, ok := strings.Cut(string(fixture), "def run(")
	_, issue, found := strings.Cut(string(fixture), "# Real short-lived")
	issue, _, end := strings.Cut(issue, "conf.write_text(standalone)")
	if !ok || !found || !end || !strings.Contains(issue, "timedelta(hours=2)") {
		t.Fatal("renewal fixture boundary changed")
	}
	// Avoid an unrelated certificate-expiry repair in the fresh diagnosis.
	issue = strings.Replace(issue, "timedelta(hours=2)", "timedelta(days=60)", 1)
	setup := header + "# Real short-lived" + issue + `
conf.write_text(base.replace('installer = None', 'installer = nginx') + 'nginx\n')
conf.chmod(0o600)
Path('webroot.conf').write_text(webroot)
`
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "unshare", append(flags, "/bin/bash", "-euc", legacyTLSSandbox,
		"legacy-tls", setup, conf, legacyTLSIndex, client)...)
	cmd.ExtraFiles = []*os.File{exe}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/bin:/sbin", "OPENSSL_CONF=/dev/null", "HOME=/root", "XKIT_LEGACY_TLS_CHILD=1", "GOMAXPROCS=1", "GOPROXY=off"}
	cmd.Env = append(cmd.Env, "TLS_FINAL_CHECK="+scenario)
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("--- PASS: TestLegacyTLSNamespace")) {
		t.Fatalf("%v: %s", err, out)
	}
}

const legacyTLSSandbox = `
[[ $$ == 1 && $EUID == 0 ]]
for d in /etc /var /tmp /run /root /home /usr/local; do mount -n -t tmpfs -o mode=755 none "$d"; done
cd /run; umask 022; ip link set lo up
mkdir -p bin /etc/nginx/conf.d /etc/ssl/certs /var/lib/xkit-panel /var/log/nginx /var/cache/nginx /var/lib/nginx /var/www/camo
printf 'root:x:0:0::/:/bin/sh\n' >/etc/passwd; printf 'root:x:0:\n' >/etc/group
printf '127.0.0.1 localhost panel.example.org\n' >/etc/hosts
printf 'user root root; pid /run/nginx.pid; events {} http { access_log off; include /etc/nginx/conf.d/*.conf; }\n' >/etc/nginx/nginx.conf
PATH=/run/bin /usr/bin/python3 -IB -c "$1" fixture
cp ca.pem /etc/ssl/certs/ca-certificates.crt
live=/etc/letsencrypt/live/panel.example.org
openssl verify -purpose sslserver -verify_hostname panel.example.org -untrusted "$live/chain.pem" "$live/cert.pem"
mkdir /run/renewal
mkdir -p /etc/letsencrypt/accounts/acme-v02.api.letsencrypt.org
printf 'original-account' >/etc/letsencrypt/accounts/acme-v02.api.letsencrypt.org/marker
mv /etc/letsencrypt/renewal/panel.example.org.conf /run/renewal/
mount -n --bind /run/renewal /etc/letsencrypt/renewal
date -u -d '+6 hours' '+%a %Y-%m-%d %H:%M:%S UTC' >/run/next-timer
if [[ $TLS_FINAL_CHECK == vote-proof ]]; then
  # /usr and all parents of the unit files need mapped root ownership.
  mkdir -p /etc/systemd/system/timers.target.wants usr/{local,lib/systemd/system} pkg
  mount -n --bind /usr/lib pkg
  for d in bin sbin lib64 share; do
    [[ -d /usr/$d ]] || continue
    mkdir usr/$d; mount -n --bind /usr/$d usr/$d
  done
  for p in /run/pkg/*; do [[ $p == /run/pkg/systemd ]] || ln -s "$p" usr/lib/; done
  printf '%s\n' '[Unit]' '[Timer]' 'OnCalendar=*-*-* 00,12:00:00' RandomizedDelaySec=43200 Persistent=true '[Install]' WantedBy=timers.target >usr/lib/systemd/system/certbot.timer
  printf '%s\n' '[Unit]' '[Service]' Type=oneshot 'ExecStart=/usr/bin/certbot -q renew' PrivateTmp=true >usr/lib/systemd/system/certbot.service
  mount -n --rbind usr /usr
fi
printf '%s' "$4" >bin/certbot
cat >bin/systemctl <<'SH'
#!/bin/sh
set -eu
case "$*" in
 'is-enabled certbot.timer')
   if test -f /run/timer-disabled || { test -d /etc/systemd/system/timers.target.wants && ! test -L /etc/systemd/system/timers.target.wants/certbot.timer; }; then
     echo disabled; exit 1
   fi
   if test -f /run/final-check && test -f /etc/letsencrypt/renewal-hooks/deploy/xkit-panel-nginx; then
     if test -f /run/activated; then
       if test -f /var/lib/xkit-tls/pending.json; then echo pending; else echo cleared; fi >/run/observed
       case "$(cat /run/final-check)" in
         inspect) exit 1;;
         plan) touch /etc/nginx/conf.d/xkit-panel.conf.api-state;;
       esac
     fi
     touch /run/activated
   fi
   echo enabled;;
 'daemon-reload') :;;
 'show --all -p LoadState,FragmentPath,DropInPaths,NeedDaemonReload certbot.'*)
   printf '%s\n' LoadState=loaded "FragmentPath=/usr/lib/systemd/system/$5" DropInPaths= NeedDaemonReload=no;;
 'show -p InvocationID --value certbot.timer') echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;;
 'show -p ActiveEnterTimestampMonotonic --value certbot.timer') echo 1;;
 'is-active certbot.timer'|'is-active nginx'|'is-active --quiet nginx'|'is-active xkit-panel'|'is-active --quiet xkit-panel') echo active;;
 'show -p NextElapseUSecRealtime --value certbot.timer') cat /run/next-timer;;
 'show nginx --all -p LoadState,ActiveState,SubState,MainPID,FragmentPath,DropInPaths,NeedDaemonReload')
   printf '%s\n' LoadState=loaded ActiveState=active SubState=running "MainPID=$(cat /run/nginx.pid)" FragmentPath=/usr/lib/systemd/system/nginx.service DropInPaths= NeedDaemonReload=no;;
 'reload nginx')
   echo reload >>/run/reloads
   master=$(cat /run/nginx.pid)
   workers=$(cat /proc/$master/task/$master/children)
   /usr/sbin/nginx -s reload
   # A successful signal is not a completed reload. Wait for old workers to drain.
   for worker in $workers; do
     n=0
     while kill -0 "$worker" 2>/dev/null; do n=$((n+1)); test "$n" -lt 200; sleep .02; done
   done;;
 *) exit 1;;
esac
SH
for b in certbot systemctl; do chmod 755 bin/$b; mount -n --bind /run/bin/$b /usr/bin/$b; cmp /run/bin/$b /usr/bin/$b; done
printf '%s' "$2" >/etc/nginx/conf.d/xkit-panel.conf
printf '%s' "$3" >/var/www/camo/index.html
nginx -t -q; nginx
for i in {1..100}; do [[ -s /run/nginx.pid ]] && break; sleep .02; done
[[ $(readlink /proc/$(cat /run/nginx.pid)/exe) == /usr/sbin/nginx ]]
touch /run/legacy-tls-ready
exec /proc/self/fd/3 -test.run '^TestLegacyTLSNamespace$' -test.v
`

// The worker resets PATH. This executable is mounted over the package binary.
// A file bind would prevent os.replace: bind the renewal directory instead.
const legacyTLSCertbot = `#!/usr/bin/python3 -I
import argparse, os, sys, tempfile
from pathlib import Path
with open('/run/actions', 'a') as log:
    print(sys.argv[1] if len(sys.argv)>1 else 'invalid', file=log)
p = argparse.ArgumentParser(allow_abbrev=False)
p.add_argument('verb', choices=('reconfigure', 'renew'))
p.add_argument('--cert-name', required=True, choices=['panel.example.org'])
p.add_argument('--installer', choices=['none'])
p.add_argument('-w', '--webroot-path', choices=['/var/www/xkit-acme'])
for flag in ('--webroot', '--dry-run', '--no-random-sleep-on-renew', '--no-directory-hooks', '--non-interactive', '-q'):
    p.add_argument(flag, action='store_true')
a = p.parse_args()
if a.verb == 'renew':
    sys.exit(0 if a.dry_run else 1)
if not (a.webroot and a.webroot_path and a.installer == 'none'):
    sys.exit(1)
conf = Path('/etc/letsencrypt/renewal') / (a.cert_name + '.conf')
with tempfile.NamedTemporaryFile(dir=conf.parent, delete=False) as tmp:
    tmp.write(Path('/run/webroot.conf').read_bytes())
os.replace(tmp.name, conf)
`

func legacyTLSListeners(t *testing.T) {
	t.Helper()
	listen := func(addr string) net.Listener {
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, legacyTLSHealth)
	})
	health := &http.Server{Handler: mux, ReadHeaderTimeout: 2 * time.Second}
	go health.Serve(listen("127.0.0.1:8080"))
	t.Cleanup(func() { health.Close() })
	front := listen("127.0.0.1:443")
	go func() {
		for {
			c, err := front.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				up, err := net.DialTimeout("tcp4", "127.0.0.1:8443", time.Second)
				if err != nil {
					return
				}
				defer up.Close()
				go io.Copy(up, c)
				io.Copy(c, up)
			}()
		}
	}()
}

func legacyTLSRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func legacyTLSProbe(t *testing.T, leaf []byte, migrated bool) {
	t.Helper()
	if legacyTLSRead(t, "/var/www/camo/index.html") != legacyTLSIndex {
		t.Fatal("unexpected site on disk")
	}
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{ServerName: legacyTLSDomain}}
	get := func(addr, want string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "GET", addr, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = legacyTLSDomain
		res, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(addr, err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(io.LimitReader(res.Body, int64(len(want)+1)))
		if err != nil || res.StatusCode != 200 || string(body) != want {
			t.Fatalf("%s: expected direct 200 and exact bytes, got %d (%v)", addr, res.StatusCode, err)
		}
		if req.URL.Scheme == "https" && (res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || !bytes.Equal(res.TLS.PeerCertificates[0].Raw, leaf)) {
			t.Fatalf("%s: unexpected TLS leaf or chain", addr)
		}
	}
	get("https://127.0.0.1:8443/", legacyTLSIndex)
	get("https://127.0.0.1:443/", legacyTLSIndex)
	get("http://127.0.0.1:8081/", legacyTLSIndex)
	get("http://127.0.0.1:8080/api/health", legacyTLSHealth)
	const path = "/.well-known/acme-challenge/"
	token, want := newUUID(), legacyTLSIndex
	if migrated {
		want = newUUID()
		name := "/var/www/xkit-acme" + path + token
		if err := os.WriteFile(name, []byte(want), 0644); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(name)
	}
	get("http://127.0.0.1:80"+path+token, want)
	t.Logf("verified index, TLS chain and original leaf on 8443/443, 8081, health and HTTP-01 bytes (migrated=%t)", migrated)
}

func legacyTLSFinalCheck(t *testing.T, scenario string) {
	isolateRestoreLock(t)
	legacyTLSListeners(t)
	release, err := panelUpdateAcquireLock()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	const conf = "/etc/letsencrypt/renewal/" + legacyTLSDomain + ".conf"
	original, vhost := legacyTLSRead(t, conf), legacyTLSRead(t, nginxConfPath)
	leaf, _ := pem.Decode([]byte(legacyTLSRead(t, "/etc/letsencrypt/live/"+legacyTLSDomain+"/cert.pem")))
	if err := os.WriteFile("/run/final-check", []byte(scenario), 0600); err != nil {
		t.Fatal(err)
	}
	const timerLink = "/etc/systemd/system/timers.target.wants/certbot.timer"
	const foreignTarget = "/usr/lib/systemd/system/./certbot.timer"
	const content = "# operator change\n"
	var foreign string
	if scenario == "cancel" || strings.HasPrefix(scenario, "vote-") {
		site, e := masterTLSPlan(t.Context(), nginxTestPrefix, legacyTLSDomain)
		var plan DoctorCheck
		if e == nil {
			e = site.Plan(t.Context(), legacyTLSDomain, &plan)
		}
		if e != nil {
			t.Fatal("no migration plan:", e)
		}
		site.Stamp = plan.Stamp
		lock, e := os.OpenFile("/etc/letsencrypt/.certbot.lock", os.O_CREATE|os.O_RDWR, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer lock.Close()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		called := false
		err = site.Apply(ctx, legacyTLSDomain, func(ctx context.Context, inspected DoctorCheck) error {
			called = true
			if e := syscall.FcntlFlock(lock.Fd(), syscall.F_SETLK, &syscall.Flock_t{Type: syscall.F_WRLCK}); e != syscall.EAGAIN && e != syscall.EACCES {
				t.Errorf("Certbot lock not held: %v", e)
			}
			ordinary := InspectMasterRenewal(ctx, nginxTestPrefix, legacyTLSDomain)
			if inspected.Status != "ok" || ordinary.Status != "warn" || !strings.Contains(ordinary.Detail, "прервана") {
				t.Error("ordinary diagnosis did not refuse pending migration")
			}
			switch scenario {
			case "cancel":
				cancel()
			case "vote-timer":
				foreign = "/run/timer-disabled"
			case "vote-proof":
				// A replacement link leaves enabled/active unchanged.
				if !plan.TLSTimer || os.Symlink(foreignTarget, timerLink+".new") != nil || os.Rename(timerLink+".new", timerLink) != nil {
					t.Fatal("could not replace worker's timer link")
				}
			case "vote-hook":
				foreign = "/etc/letsencrypt/renewal-hooks/deploy/other"
			case "vote-chain":
				foreign = "/etc/letsencrypt/live/" + legacyTLSDomain + "/chain.pem"
			case "vote-inspect":
				foreign = "/etc/letsencrypt/renewal/.xkit-panel-backup"
			}
			if foreign != "" {
				if e := os.WriteFile(foreign, []byte(content), 0755); e != nil {
					t.Fatal(e)
				}
			}
			return nil
		})
		if !called {
			t.Fatal("worker never reached the vote")
		}
	} else {
		err = applyMasterTLS(t.Context(), nginxTestPrefix, legacyTLSDomain, "", false)
	}
	want := scenario == "success"
	if (err == nil) != want {
		t.Fatalf("unexpected result: %v", err)
	}
	if legacyTLSRead(t, "/run/observed") != "pending\n" {
		t.Error("journal cleared before final inspection")
	}
	if foreign != "" && legacyTLSRead(t, foreign) != content {
		t.Fatal("rollback overwrote operator change")
	}
	if scenario == "vote-proof" {
		if target, e := os.Readlink(timerLink); e != nil || target != foreignTarget {
			t.Fatal("rollback removed replacement timer link")
		}
		if _, e := os.Lstat(tlsJournal); e != nil {
			t.Fatal("lost journal for conflicting timer change")
		}
	} else if _, e := os.Lstat(tlsJournal); !os.IsNotExist(e) {
		t.Fatal("transaction did not finish")
	}
	if !want {
		if legacyTLSRead(t, conf) != original || legacyTLSRead(t, nginxConfPath) != vhost || legacyTLSRead(t, "/run/reloads") != "reload\nreload\n" {
			t.Fatal("failed final check left candidate installed")
		}
		for _, path := range []string{"/var/www/xkit-acme", "/etc/letsencrypt/renewal-hooks/deploy/xkit-panel-nginx"} {
			if _, e := os.Lstat(path); !os.IsNotExist(e) {
				t.Fatal("not rolled back:", path)
			}
		}
	} else if InspectMasterRenewal(t.Context(), nginxTestPrefix, legacyTLSDomain).Status != "ok" {
		t.Fatal("committed renewal not confirmed")
	}
	legacyTLSProbe(t, leaf.Bytes, want)
}

func legacyTLSOwnerFlow(t *testing.T) {
	isolateRestoreLock(t)
	legacyTLSListeners(t)
	const live = "/etc/letsencrypt/live/" + legacyTLSDomain + "/cert.pem"
	const conf = "/etc/letsencrypt/renewal/" + legacyTLSDomain + ".conf"
	leaf, _ := pem.Decode([]byte(legacyTLSRead(t, live)))
	if leaf == nil {
		t.Fatal("no original leaf")
	}
	legacyTLSProbe(t, leaf.Bytes, false)
	s, owner := newAPITestServer(t)
	s.domain = legacyTLSDomain
	s.SetAPIPrefix(nginxTestPrefix)
	router := s.Router()
	request := func(method, path, body string, status int, dest any) {
		t.Helper()
		r := httptest.NewRequest(method, "https://"+s.domain+path, strings.NewReader(body))
		r.Header.Set("Origin", "https://"+s.domain)
		r.Header.Set("Content-Type", "application/json")
		owner(r)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != status || (dest != nil && json.Unmarshal(w.Body.Bytes(), dest) != nil) {
			t.Fatalf("%s %s: expected %d, got %d or invalid JSON", method, r.URL.Path, status, w.Code)
		}
	}
	diagnose := func() DoctorCheck {
		t.Helper()
		var checks []DoctorCheck
		request("GET", "/api/doctor", "", 200, &checks)
		rows := map[string]DoctorCheck{}
		for _, c := range checks {
			switch c.ID {
			case "cert", "camo", "nginx_response", "nginx_config", "cert_renewal":
				if _, dup := rows[c.ID]; dup || c.NodeID != "" {
					t.Fatalf("ambiguous master check %s", c.ID)
				}
				rows[c.ID] = c
			}
		}
		for _, id := range []string{"cert", "camo", "nginx_response", "nginx_config"} {
			if id == "nginx_config" && rows["cert_renewal"].TLSTemplate {
				if rows[id].Status != "info" || rows[id].Fixable || rows[id].Key != "" {
					t.Fatal("partial nginx repair alongside TLS")
				}
				continue
			}
			if c := rows[id]; c.Status != "ok" || c.Fixable || c.Key != "" {
				t.Fatalf("%s: %s %s", id, c.Status, c.Detail)
			}
		}
		return rows["cert_renewal"]
	}
	original := legacyTLSRead(t, conf)
	vhost := legacyTLSRead(t, nginxConfPath)
	offer := diagnose()
	if !strings.Contains(original, "installer = nginx\n") || !strings.Contains(original, "authenticator = nginx\n") || legacyTLSRead(t, conf) != original || legacyTLSRead(t, nginxConfPath) != vhost {
		t.Fatal("expected untouched nginx+nginx settings")
	}
	for _, p := range []string{"/run/actions", "/run/reloads"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatal("diagnosis invoked Certbot or reloaded nginx")
		}
	}
	if offer.Status != "warn" || offer.Domain != s.domain || !offer.Fixable || offer.Key == "" || !offer.TLSTemplate || !offer.TLSMethod || !offer.TLSHook || !offer.TLSWebroot || offer.TLSTimer {
		t.Fatalf("no owner offer for legacy nginx+nginx: status=%q fixable=%t detail=%s", offer.Status, offer.Fixable, offer.Detail)
	}
	body := `{"confirm":true,"id":"cert_renewal","key":"` + offer.Key + `"}`
	var receipt struct {
		ID, Status string
		Job        string `json:"job_id"`
	}
	request("POST", "/api/doctor/fix", body, 202, &receipt)
	if receipt.ID != "@doctor" || receipt.Job == "" || receipt.Status != "pending" {
		t.Fatal("missing Doctor receipt")
	}
	deadline := time.Now().Add(25 * time.Second)
	for {
		var state map[string]any
		request("GET", "/api/nodes/apply-status?id=%40doctor&job_id="+url.QueryEscape(receipt.Job), "", 200, &state)
		if state["id"] != receipt.ID || state["job_id"] != receipt.Job || state["kind"] != "doctor" {
			t.Fatal("wrong job receipt")
		}
		if state["done"] == true && state["status"] == "applied" {
			break
		}
		if state["done"] != false || state["status"] != "pending" || time.Now().After(deadline) {
			t.Fatal("migration not confirmed", state["status"], state["error"])
		}
		time.Sleep(40 * time.Millisecond)
	}
	request("POST", "/api/doctor/fix", body, 409, nil)
	events, err := s.store.RecentEvents(20)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, row := range events {
		msg, _ := row["message"].(string)
		if row["kind"] == "doctor" && strings.Contains(msg, "cert_renewal") {
			count++
			if row["severity"] != "ok" || strings.Contains(msg, offer.Key) || strings.Contains(msg, nginxTestPrefix) {
				t.Fatal("incorrect or sensitive repair history")
			}
		}
	}
	if count != 1 {
		t.Fatal("expected exactly one TLS repair in history")
	}
	legacyTLSProbe(t, leaf.Bytes, true)
	if c := diagnose(); c.Status != "ok" || c.Domain != s.domain || c.Fixable || c.Repairable || c.Key != "" {
		t.Fatalf("repeat diagnosis: %s %s", c.Status, c.Detail)
	}
	if !strings.Contains(legacyTLSRead(t, conf), "authenticator = webroot\n") || strings.Count(legacyTLSRead(t, nginxConfPath), "location /.well-known/acme-challenge/") != 1 {
		t.Fatal("expected one challenge location and webroot renewal")
	}
	if actions := legacyTLSRead(t, "/run/actions"); actions != "reconfigure\n" && actions != "renew\n" && actions != "reconfigure\nrenew\n" {
		t.Fatalf("unexpected Certbot calls: %q", actions)
	}
	if legacyTLSRead(t, "/run/reloads") == "" {
		t.Fatal("no nginx reload")
	}
	if legacyTLSRead(t, "/etc/letsencrypt/accounts/acme-v02.api.letsencrypt.org/marker") != "original-account" {
		t.Fatal("production account changed")
	}
	if _, e := os.Lstat("/etc/letsencrypt/accounts/acme-staging-v02.api.letsencrypt.org/probe"); !os.IsNotExist(e) {
		t.Fatal("staging changed the host account directory")
	}
	if strings.Contains(legacyTLSRead(t, conf), "installer = nginx") {
		t.Fatal("old installer still active")
	}
}
