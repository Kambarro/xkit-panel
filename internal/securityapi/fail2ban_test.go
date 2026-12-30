package securityapi

// Сценарий установки запускается с временной конфигурацией и подменами служб.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func newAPI(t *testing.T) *API {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "sec.db"))
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return New(Deps{Store: st})
}

func TestUnbanRejectsInjectionAndEmptyIP(t *testing.T) {
	a := newAPI(t)
	for _, ip := range []string{"", "1.2.3.4; rm -rf /", "$(id)", "1.2.3.4\nfoo", "abc"} {
		w := httptest.NewRecorder()
		body := `{"ip":"` + strings.ReplaceAll(ip, `"`, `\"`) + `"}`
		a.Fail2banUnban(w, httptest.NewRequest(http.MethodPost, "/api/fail2ban/unban", strings.NewReader(body)))
		if w.Code != http.StatusBadRequest {
			t.Errorf("ip=%q: status=%d, want 400", ip, w.Code)
		}
	}
}

func TestSetupNodeRequiresNode(t *testing.T) {
	a := newAPI(t)
	w := httptest.NewRecorder()
	a.Fail2banSetupNode(w, httptest.NewRequest(http.MethodPost, "/api/fail2ban/setup", strings.NewReader(`{}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400", w.Code)
	}
}

func TestStatusUnknownNodeIs404(t *testing.T) {
	a := newAPI(t)
	w := httptest.NewRecorder()
	a.Fail2banStatus(w, httptest.NewRequest(http.MethodGet, "/api/fail2ban?node=nope", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("status=%d, want 404", w.Code)
	}
}

func TestSetupNodeRejectsInvalidStoredPort(t *testing.T) {
	a := newAPI(t)
	if err := a.Store.UpsertNode(store.Node{ID: "chosen", Host: "node.example", Country: "NL", SSHPort: 32223}); err != nil {
		t.Fatal(err)
	}
	a.sshFn = func(host, script string) (string, error) {
		t.Fatal("invalid port sent to SSH")
		return "", nil
	}
	for _, port := range []int{0, -1, 65536} {
		if _, err := a.Store.DB().Exec(`UPDATE nodes SET ssh_port=? WHERE id='chosen'`, port); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		a.Fail2banSetupNode(w, httptest.NewRequest(http.MethodPost, "/api/fail2ban/setup", strings.NewReader(`{"node":"chosen"}`)))
		if w.Code != http.StatusConflict {
			t.Errorf("port %d: status=%d", port, w.Code)
		}
	}
}

// Сценарий ноды запускаем только с временным /etc/fail2ban и закрытым PATH.
func nodeSandbox(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	path, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, d+"/python3"); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"apt-get", "systemctl", "client"} {
		if err := os.WriteFile(d+"/"+tool, []byte(`#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> log
if [ -f failure ] && [ "$(/bin/cat failure)" = "$*" ]; then exit 1; fi
case "${0##*/} $*" in
 'apt-get install '*) /bin/mkdir -p fail2ban/jail.d && /bin/cp client fail2ban-client;;
 'systemctl is-active --quiet fail2ban') [ -f fail2ban-client ] || exit 3;;
 'systemctl is-enabled fail2ban') echo enabled;;
 'fail2ban-client get sshd banip') /bin/cat bans;;
 'fail2ban-client get sshd actions') printf 'The jail sshd has the following actions:\niptables-multiport\n';;
 'fail2ban-client get sshd action iptables-multiport protocol')
   if [ -f protocol ]; then /bin/cat protocol; else echo tcp; fi
   if [ -f reload-after-protocol ]; then echo tcp,udp > protocol; fi;;
 'fail2ban-client get sshd action iptables-multiport port')
   if [ -f stale ]; then echo 22
   elif [ -f reload-after-port ]; then echo 32123; : > stale; echo tcp > protocol
   elif [ -f reload-after-protocol ]; then echo 32123
   else /bin/sed -n 's/^port = //p' fail2ban/jail.d/xkit-node-sshd.local; fi;;
esac
`), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(d+"/bans", []byte("203.0.113.7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return d
}

func runNodeScript(t *testing.T, d, script, connection string) (string, error) {
	t.Helper()
	cmd := exec.Command("/bin/sh", "-c", strings.ReplaceAll(script, "/etc/fail2ban", d+"/fail2ban"))
	cmd.Dir = d
	cmd.Env = []string{"PATH=" + d, "SSH_CONNECTION=" + connection}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func setupNodeAPI(t *testing.T) *API {
	t.Helper()
	a := newAPI(t)
	for _, n := range []store.Node{{ID: "chosen", Host: "node.example", Country: "NL", SSHPort: 32223}, {ID: "other", Host: "node.example", Country: "DE", SSHPort: 22}} {
		if err := a.Store.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}
	return a
}

func TestSetupNodeChecksSessionBeforeInstall(t *testing.T) {
	a := setupNodeAPI(t)
	for _, conn := range []string{"", "192.0.2.1 32223 192.0.2.2 22", "invalid 8888 192.0.2.2 32223", "192.0.2.1 2222 192.0.2.2 32223 extra", "192.0.2.1 2222\n192.0.2.2 32223", "192.0.2.1 2222 :: 32223"} {
		d := nodeSandbox(t)
		a.sshFn = func(host, script string) (string, error) {
			if host != "node.example" {
				t.Fatalf("unexpected host %s", host)
			}
			return runNodeScript(t, d, script, conn)
		}
		w := httptest.NewRecorder()
		a.Fail2banSetupNode(w, httptest.NewRequest(http.MethodPost, "/api/fail2ban/setup", strings.NewReader(`{"node":"chosen"}`)))
		if log, err := os.ReadFile(d + "/log"); !os.IsNotExist(err) || w.Code != 500 || !strings.Contains(w.Body.String(), "SSH_CONNECTION") {
			t.Fatalf("connection=%q HTTP %d: %s, calls %s", conn, w.Code, w.Body, log)
		}
	}
}

func TestSetupFreshNodeSSHPort(t *testing.T) {
	for _, script := range []string{F2bSetupScript(32223), F2bSetupScript()} {
		d := nodeSandbox(t)
		readyNFT(t, d)
		out, err := runNodeScript(t, d, script, "2001:db8::1 45000 2001:db8::2 32223")
		if err != nil || strings.TrimSpace(out) != "F2B_OK" {
			t.Fatalf("setup: %v %s", err, out)
		}
		cfg, err := os.ReadFile(d + "/fail2ban/jail.d/xkit-node-sshd.local")
		if err != nil || !strings.Contains(string(cfg), "\nport = 32223\n") || !strings.Contains(string(cfg), "ignoreip = 127.0.0.1/8 ::1 2001:db8::1\n") || strings.Contains(string(cfg), "[DEFAULT]") {
			t.Fatalf("config: %v %s", err, cfg)
		}
		for _, want := range []string{"maxretry = 5", "bantime.increment = true", "bantime.maxtime = -1"} {
			if !strings.Contains(string(cfg), want) {
				t.Errorf("в конфиге jail нет %q", want)
			}
		}
		log, _ := os.ReadFile(d + "/log")
		for _, want := range []string{"fail2ban-client -t", "fail2ban-client reload sshd", "fail2ban-client status sshd"} {
			if !strings.Contains(string(log), want) {
				t.Fatalf("missing %s: %s", want, log)
			}
		}
		if strings.Contains(string(log), "restart") || strings.Contains(string(log), "unban") {
			t.Fatalf("destructive update: %s", log)
		}
	}
}

const legacyNodeJail = `[DEFAULT]
maxretry = 5
findtime = 10m
bantime  = 5m
bantime.increment = true
bantime.factor = 12
bantime.maxtime = -1
backend = systemd

[sshd]
enabled = true
port    = 22
mode    = aggressive
`

func installedNode(t *testing.T, jail string) string {
	t.Helper()
	d := nodeSandbox(t)
	if err := os.MkdirAll(d+"/fail2ban/jail.d", 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(d+"/client", d+"/fail2ban-client"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d+"/fail2ban/jail.local", []byte(jail), 0600); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestSetupMigratesLegacyNodeOnly(t *testing.T) {
	d := installedNode(t, legacyNodeJail)
	const custom = "[nginx-http-auth]\nenabled = true\nmaxretry = 77\n"
	if err := os.WriteFile(d+"/fail2ban/jail.d/nginx.local", []byte(custom), 0600); err != nil {
		t.Fatal(err)
	}
	for _, port := range []string{"30222", "30222", "45000"} {
		out, err := runNodeScript(t, d, F2bSetupScript(), "192.0.2.1 5555 192.0.2.2 "+port)
		if err != nil || strings.TrimSpace(out) != "F2B_OK" {
			t.Fatalf("setup: %v %s", err, out)
		}
		cfg, err := os.ReadFile(d + "/fail2ban/jail.d/xkit-node-sshd.local")
		if err != nil || !strings.Contains(string(cfg), "\nport = "+port+"\n") {
			t.Fatalf("%v: %s", err, cfg)
		}
	}
	for path, want := range map[string]string{"fail2ban/jail.local": legacyNodeJail, "fail2ban/jail.d/nginx.local": custom, "bans": "203.0.113.7\n"} {
		if got, err := os.ReadFile(d + "/" + path); err != nil || string(got) != want {
			t.Fatalf("%s modified: %s %v", path, got, err)
		}
	}
	log, _ := os.ReadFile(d + "/log")
	if strings.Count(string(log), "reload sshd") != 2 || strings.Contains(string(log), "restart") || strings.Contains(string(log), "unban") {
		t.Fatalf("unexpected calls: %s", log)
	}
}

func TestSetupNodeRefusesConflictsBeforeChange(t *testing.T) {
	for _, tc := range []struct{ name, path, body string }{
		{"owner jail", "fail2ban/jail.local", "[sshd]\nport = 22,2222\nignoreip = 192.0.2.0/24\n"},
		{"owner drop-in", "fail2ban/jail.d/owner.local", "[sshd]\nenabled = false\n"},
		{"owner default", "fail2ban/jail.d/setup.conf", "[DEFAULT]\nignoreip = 192.0.2.0/24\n"},
		{"same filename", "fail2ban/jail.d/xkit-node-sshd.local", "[sshd]\nport=10000\n"},
		{"blocked peer", "bans", "203.0.113.7 192.0.2.1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := installedNode(t, legacyNodeJail)
			if err := os.WriteFile(d+"/"+tc.path, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			out, err := runNodeScript(t, d, F2bSetupScript(32022), "192.0.2.1 5555 192.0.2.2 32022")
			if err == nil || strings.Contains(out, "F2B_OK") {
				t.Errorf("setup succeeded: %s", out)
			}
			if got, _ := os.ReadFile(d + "/" + tc.path); string(got) != tc.body {
				t.Errorf("owner data changed: %s", got)
			}
			const managed = "fail2ban/jail.d/xkit-node-sshd.local"
			if _, err := os.Lstat(d + "/" + managed); tc.path != managed && !os.IsNotExist(err) {
				t.Error("policy overlaid")
			}
			log, _ := os.ReadFile(d + "/log")
			if strings.Contains(string(log), "reload") || strings.Contains(string(log), "unban") {
				t.Fatalf("unexpected calls: %s", log)
			}
		})
	}
}

func TestSetupNodeRollsBackOnFailure(t *testing.T) {
	for _, failure := range []string{"-t", "reload sshd", "get sshd action iptables-multiport protocol"} {
		t.Run(failure, func(t *testing.T) {
			d := installedNode(t, legacyNodeJail)
			setup := func(port string) (string, error) {
				return runNodeScript(t, d, F2bSetupScript(), "192.0.2.1 5555 192.0.2.2 "+port)
			}
			out, err := setup("22")
			if err != nil {
				t.Fatalf("initial: %v %s", err, out)
			}
			path := d + "/fail2ban/jail.d/xkit-node-sshd.local"
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(d+"/failure", []byte(failure), 0600); err != nil {
				t.Fatal(err)
			}
			out, err = setup("32223")
			if err == nil || strings.Contains(out, "F2B_OK") {
				t.Errorf("setup succeeded: %s", out)
			}
			if got, _ := os.ReadFile(path); string(got) != string(before) {
				t.Errorf("config not restored: %s", got)
			}
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			out, err = setup("32223")
			if err == nil || strings.Contains(out, "F2B_OK") {
				t.Errorf("setup succeeded: %s", out)
			}
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Error("broken drop-in left behind")
			}
		})
	}
}

func TestSetupNodeRejectsStaleAction(t *testing.T) {
	d := installedNode(t, legacyNodeJail)
	if err := os.WriteFile(d+"/stale", nil, 0600); err != nil {
		t.Fatal(err)
	}
	out, err := runNodeScript(t, d, F2bSetupScript(32022), "192.0.2.1 5555 192.0.2.2 32022")
	if err == nil || strings.Contains(out, "F2B_OK") {
		t.Errorf("setup succeeded despite stale action on 22: %s", out)
	}
	if _, err := os.Lstat(d + "/fail2ban/jail.d/xkit-node-sshd.local"); !os.IsNotExist(err) {
		t.Error("stale drop-in left behind")
	}
}

func TestSetupNodeUsesPortOfRequestedID(t *testing.T) {
	a := setupNodeAPI(t)
	for _, tc := range []struct {
		out    string
		status int
	}{{"F2B_OK\n", 200}, {"NOT_F2B_OK\n", 500}} {
		a.sshFn = func(host, script string) (string, error) {
			if host != "node.example" || script != F2bSetupScript(32223) {
				t.Fatal("wrong node or port")
			}
			return tc.out, nil
		}
		w := httptest.NewRecorder()
		a.Fail2banSetupNode(w, httptest.NewRequest(http.MethodPost, "/api/fail2ban/setup", strings.NewReader(`{"node":"chosen","ssh_port":22}`)))
		if w.Code != tc.status {
			t.Errorf("out=%q: HTTP %d: %s", tc.out, w.Code, w.Body)
		}
	}
}

func TestSetupNodeDoesNotStartUnverifiedService(t *testing.T) {
	d := installedNode(t, legacyNodeJail)
	if err := os.WriteFile(d+"/failure", []byte("is-active --quiet fail2ban"), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := runNodeScript(t, d, F2bSetupScript(32022), "192.0.2.1 5555 192.0.2.2 32022")
	log, _ := os.ReadFile(d + "/log")
	if err == nil || strings.Contains(out, "F2B_OK") || strings.Contains(string(log), "start") {
		t.Errorf("setup despite unknown state: %s %s", out, log)
	}
}
