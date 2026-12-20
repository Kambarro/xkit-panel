package nodesapi

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/tunnel"
)

func TestAddNodeRejectInvalidPath(t *testing.T) {
	for _, field := range []string{`"path_mode":"bad"`, `"port":65536`, `"port":-1`, `"tunnel":"awg"`} {
		w := httptest.NewRecorder()
		new(API).AddNode(w, httptest.NewRequest("POST", "/api/nodes", strings.NewReader(`{"host":"node.example","country":"DE",`+field+`}`)))
		if w.Code != 400 || strings.Contains(w.Body.String(), "ssh_pass") {
			t.Errorf("%s: %d %s", field, w.Code, w.Body.String())
		}
	}
}

func TestFinishInstallationPath(t *testing.T) {
	for _, mode := range []string{"", "legacy", "auto", "optimal", "ipv4", "ipv6"} {
		var order string
		a := NewDeps(Deps{ProvisionDone: func(id string) { order = "done:" + id }, InstalledPath: func(id, m string) { order += "/" + id + ":" + m }})
		a.finishInstallation("n", mode)
		want := "done:n"
		if mode != "" && mode != "legacy" {
			want += "/n:" + mode
		}
		if order != want {
			t.Errorf("%q: %s", mode, order)
		}
	}
	new(API).finishInstallation("n", "auto")
}

func TestInstallationRoutes(t *testing.T) {
	raw := `192.0.2.3 5555 10.1.1.1 22
[{"addr_info":[{"scope":"global","local":"2001:db8::5"}]}]`
	source := func(ip netip.Addr) (netip.Addr, error) {
		if ip.Is4() {
			return netip.MustParseAddr("10.1.1.2"), nil
		}
		return netip.MustParseAddr("2001:db8::4"), nil
	}
	paths := installationPaths(raw, "198.51.100.1", source)
	if paths.IPv4.Master != "192.0.2.3" || paths.IPv4.Node != "198.51.100.1" || paths.IPv6.Master != "2001:db8::4" || paths.IPv6.Node != "2001:db8::5" {
		t.Fatalf("%+v", paths)
	}
	no6 := installationPaths(raw, "198.51.100.1", func(ip netip.Addr) (netip.Addr, error) {
		if ip.Is6() {
			return netip.Addr{}, errors.New("no route")
		}
		return source(ip)
	})
	if no6.IPv6.Master != "" || no6.IPv4 != paths.IPv4 {
		t.Fatalf("%+v", no6)
	}
}

func TestInstallationIPv6Destination(t *testing.T) {
	const inventory = `
[{"addr_info":[{"scope":"global","local":"2001:db8::2"},{"scope":"global","local":"2001:db8::3"}]}]`
	source := func(ip netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("2001:db8::1"), nil }
	for _, tc := range []struct{ ssh, host, want string }{
		{"2001:db8::1 1234 2001:db8::3 22", "node.example", "2001:db8::3"},
		{"192.0.2.1 1234 10.1.1.1 22", "2001:db8::3", "2001:db8::3"},
		{"2001:db8::1 1234 2001:db8::4 22", "node.example", ""},
		{"2001:db8::1 1234 2001:db8::2 22", "2001:db8::4", ""},
	} {
		raw := tc.ssh + inventory
		paths := installationPaths(raw, tc.host, source)
		if paths.IPv6.Node != tc.want {
			t.Errorf("%+v: %+v", tc, paths)
		}
		if tc.want != "" && !strings.Contains(installationAccess(raw, paths, 443, "awg"), " to "+tc.want+" port 443") {
			t.Errorf("wrong rule: %+v", tc)
		}
	}
}

func TestAWGWrongFamilyCannotConfirmDestination(t *testing.T) {
	raw := "2001:db8::1 1234 2001:db8::3 22\n[]"
	paths := NodePaths{IPv4: AddressPath{"192.0.2.1", "192.0.2.2", "ready"}}
	if installationAccess(raw, paths, 443, "awg") != "" {
		t.Fatal("IPv4 rule confirmed an unavailable IPv6 SSH destination")
	}
}

func TestAWGDestination(t *testing.T) {
	ip := netip.MustParseAddr
	ssh, other := ip("2001:db8::3"), ip("2001:db8::2")
	lan, wan := ip("10.1.1.1"), ip("198.51.100.1")
	paths := NodePaths{IPv6: AddressPath{"2001:db8::1", ssh.String(), "ready"}, IPv4: AddressPath{"192.0.2.1", lan.String(), "ready"}}
	for _, tc := range []struct {
		host string
		dst  netip.Addr
		dns  []netip.Addr
		want netip.Addr
	}{
		{"node.example", ssh, nil, ssh},
		{"node.example", other, nil, netip.Addr{}},
		{other.String(), ssh, nil, netip.Addr{}},
		{ssh.String(), lan, nil, ssh},
		{"node.example", lan, []netip.Addr{wan}, wan},
		{"node.example", lan, []netip.Addr{wan, ip("198.51.100.2")}, netip.Addr{}},
		{wan.String(), lan, nil, wan},
	} {
		lookup := func(_ context.Context, network, host string) ([]netip.Addr, error) {
			if tc.dns == nil || network != "ip4" || host != tc.host {
				t.Fatal("unexpected DNS lookup")
			}
			return tc.dns, nil
		}
		if got := awgDestination(context.Background(), tc.host, tc.dst, paths, lookup); got != tc.want {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}

func TestScopedWorkingPort(t *testing.T) {
	paths := NodePaths{IPv4: AddressPath{"192.0.2.1", "198.51.100.1", "ready"}, IPv6: AddressPath{"2001:db8::1", "2001:db8::2", "ready"}}
	run := func(paths NodePaths, tr tunnel.Transport, status string) string {
		t.Helper()
		cmd := exec.Command("/bin/sh", "-c", fakeUFW+`
`+ScopedTunnelScript(paths, 34567, tr))
		cmd.Env = []string{"STATUS=" + status, "PATH=/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	for tr, proto := range map[tunnel.Transport]string{tunnel.TCPReality: "tcp", tunnel.Hysteria2: "udp", "awg": "udp"} {
		v4 := "allow proto " + proto + " from 192.0.2.1 to 198.51.100.1 port 34567\n"
		v6 := "allow proto " + proto + " from 2001:db8::1 to 2001:db8::2 port 34567\n"
		for status, want := range map[string]string{"Status: active": v4 + v6, "Status: inactive": "", "Status: active\n2001:db8::2 34567/" + proto + " ALLOW IN 2001:db8::1": v4} {
			if got := run(paths, tr, status); got != want {
				t.Errorf("%s %q: %q, want %q", tr, status, got, want)
			}
		}
		for _, bad := range []string{"", "::", "::1", "fe80::1", "fd00::1", "::ffff:192.0.2.1", "2001:db8::1; echo bad", "2001:db8::1/64"} {
			copy := paths
			copy.IPv6.Master = bad
			if got := run(copy, tr, "Status: active"); got != v4 {
				t.Errorf("%s: %q", bad, got)
			}
		}
	}
	if ScopedTunnelScript(paths, 0, "awg") != "" || ScopedTunnelScript(paths, 65536, "awg") != "" || ScopedTunnelScript(paths, 443, "bogus") != "" {
		t.Fatal("invalid input")
	}
}

const fakeUFW = `ufw(){
 if [ "$1" = status ]; then printf '%s\n' "$STATUS"; return; fi
 printf '%s\n' "$*"
 [ "$STALE" = yes ] || STATUS="$STATUS
$7 $9/$3 ALLOW IN $5"
}`

func TestScopedIPv6Family(t *testing.T) {
	p := NodePaths{IPv6: AddressPath{"2001:db8::1", "2001:db8::2", "ready"}}
	for deny, blocked := range map[string]bool{
		"443/udp DENY IN Anywhere":             false,
		"440:450/udp DENY IN Anywhere":         false,
		"443/udp (v6) DENY IN Anywhere (v6)":   true,
		"443/udp DENY IN 2001:db8::/64":        true,
		"2001:db8::2 443/udp DENY IN Anywhere": true,
	} {
		cmd := exec.Command("/bin/sh", "-c", fakeUFW+"\n"+ScopedTunnelScript(p, 443, "awg"))
		cmd.Env = []string{"PATH=/usr/bin:/bin", "STATUS=Status: active\n" + deny + "\n2001:db8::2 443/udp ALLOW IN 2001:db8::1"}
		if out, err := cmd.CombinedOutput(); (err != nil) != blocked || len(out) != 0 {
			t.Errorf("%s: %q %v", deny, out, err)
		}
	}
}

func TestScopedExact(t *testing.T) {
	p := NodePaths{IPv4: AddressPath{"192.0.2.1", "198.51.100.1", "ready"}}
	const add = "allow proto udp from 192.0.2.1 to 198.51.100.1 port 443\n"
	for _, tc := range []struct {
		rule, want string
		fail       bool
	}{
		{"198.51.100.1 443/udp ALLOW IN 192.0.2.1", "", false},
		{"198.51.100.1 443/tcp ALLOW IN 192.0.2.1", add, false},
		{"198.51.100.1 8443/udp ALLOW IN 192.0.2.1", add, false},
		{"198.51.100.1 443/udp ALLOW IN 192.0.2.10", add, false},
		{"198.51.100.10 443/udp ALLOW IN 192.0.2.1", add, false},
		{"198.51.100.1 443/udp ALLOW OUT 192.0.2.1", add, false},
		{"198.51.100.1 443/udp DENY IN 192.0.2.1", "", true},
		{"443/udp REJECT IN 192.0.2.0/24", "", true},
		{"443/udp DENY IN Anywhere", "", true},
		{"440:450,800:900/udp DENY IN Anywhere", "", true},
		{"443/tcp DENY IN 192.0.2.1", add, false},
		{"443/udp (v6) DENY IN Anywhere (v6)", add, false},
		{"198.51.100.1 443/udp DENY IN 192.0.2.10", add, false},
		{"198.51.100.10 443/udp DENY IN 192.0.2.1", add, false},
		{"198.51.100.1 443/udp DENY IN 192.0.2.1\n198.51.100.1 443/udp ALLOW IN 192.0.2.1", "", true},
		{"stale", add, true},
	} {
		cmd := exec.Command("/bin/sh", "-c", fakeUFW+"\n"+ScopedTunnelScript(p, 443, tunnel.Hysteria2))
		cmd.Env = []string{"PATH=/usr/bin:/bin", "STATUS=Status: active\n" + tc.rule}
		if tc.rule == "stale" {
			cmd.Env = []string{"PATH=/usr/bin:/bin", "STALE=yes", "STATUS=Status: active"}
		}
		out, err := cmd.Output()
		if string(out) != tc.want || (err != nil) != tc.fail {
			t.Errorf("%s: %q %v", tc.rule, out, err)
		}
	}
}

// Only shell doubles are reachable; no network or installed SSH keys.
func TestInitialProvisionLocal(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ssh := `#!/bin/sh
case "$*" in *'echo OK; hostname'*|*'StrictHostKeyChecking=yes'*) ;; *) echo unsafe >> "$TRACE"; exit 1;; esac
case "$0" in */scp) if [ "$FAIL" = lost ];then echo scp >> "$TRACE";fi;; esac
case "$*" in
 *'systemd-run'*) echo move >> "$TRACE"; [ "$FAIL" = lost ] && exit 1; echo unchanged; exit 0;;
 *'command -v ss'*) echo deps >> "$TRACE"; [ "$FAIL" != deps ] || exit 1;;
 *'ip -j addr'*) echo inventory >> "$TRACE"; [ "$FAIL" != ip ] || exit 1; echo "192.0.2.1 34567 10.1.1.1 $INITIAL_PORT"; echo '[]';;
 *'echo installed'*) echo install >> "$TRACE"; echo installed;;
 *'xray x25519'*) echo 'PrivateKey: test'; echo 'Password: test';;
 *'ufw --force enable'*|*'ufw default '*|*'ufw allow 443/'*) echo unsafe >> "$TRACE";;
 *'ufw allow proto tcp from 192.0.2.1 to 10.1.1.1 port 23456'*) echo scoped >> "$TRACE"; [ "$FAIL" != deny ] || exit 1;;
 *'ufw allow proto udp from 192.0.2.1 to 10.1.1.1 port 23456'*) echo udp >> "$TRACE"; exit 1;;
 *'systemctl is-active xray'*) echo check >> "$TRACE"; [ "$FAIL" != yes ] || exit 1; echo active;;
 *) echo OK;;
esac
`
	for _, bin := range []string{"ssh", "scp"} {
		if err := os.WriteFile(filepath.Join(dir, bin), []byte(ssh), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	trace := filepath.Join(dir, "trace")
	t.Setenv("TRACE", trace)
	for _, tc := range []struct{ mode, fail, want string }{{"legacy", "lost", "error"}, {"legacy", "ssh22", "done"}, {"", "ssh22", "done"}, {"optimal", "no", "done:optimal"}, {"ipv6", "yes", "error"}, {"auto", "master", "error"}, {"legacy", "no", "done"}, {"", "no", "done"}, {"", "udp", "error"}, {"auto", "deps", "error"}, {"auto", "ip", "error"}, {"auto", "deny", "error"}} {
		t.Setenv("FAIL", tc.fail)
		os.Remove(trace)
		var got string
		a := NewDeps(Deps{Store: st, ProvisionDone: func(string) { got = "done" }, ProvisionError: func(string, string) { got = "error" }, InstalledPath: func(_, m string) { got += ":" + m }, RewriteMasterOutbound: func(string, map[string]any) error {
			if tc.fail == "master" {
				return errors.New("failed")
			}
			return nil
		}, MasterSnapshot: func() ([]byte, error) { return nil, nil }})
		tr := "reality"
		if tc.fail == "udp" {
			tr = "hysteria2"
		}
		initial := 2222
		t.Setenv("INITIAL_PORT", "2222")
		if tc.fail == "ssh22" || tc.fail == "lost" {
			initial = 22
			t.Setenv("INITIAL_PORT", "22")
		}
		// Existing nodes must use the exact SSH port stored for their ID.
		if err := st.UpsertNode(store.Node{ID: "n", Host: "198.51.100.1", SSHPort: initial, Port: 23456, Enabled: true}); err != nil {
			t.Fatal(err)
		}
		a.provisionNode("n", "198.51.100.1", initial, 23456, tr, "root", "", "dummy", "node", tc.mode)
		data, _ := os.ReadFile(trace)
		logs := string(data)
		if tc.fail == "lost" && strings.Contains(logs, "scp") {
			t.Fatal("continued after lost supervisor")
		}
		if strings.Contains(logs, "move") != (initial == 22 && tc.mode != "") {
			t.Errorf("SSH migration %+v trace=%s", tc, logs)
		}
		if (tc.fail == "ip" || tc.fail == "deps" || tc.fail == "udp") && strings.Contains(logs, "install") || tc.fail == "udp" && !strings.Contains(logs, "udp") || tc.mode == "" && tc.fail == "no" && !strings.Contains(logs, "scoped\ninstall") {
			t.Errorf("preflight %+v: %q", tc, logs)
		}
		if got != tc.want || strings.Contains(logs, "unsafe") || tc.mode != "" && tc.fail == "no" && (!strings.Contains(logs, "inventory") || !strings.Contains(logs, "scoped") || !strings.Contains(logs, "check")) {
			t.Errorf("%+v: %q, trace=%q", tc, got, logs)
		}
	}
}

func TestWorkingPortReadback(t *testing.T) {
	for _, tc := range []struct {
		transport           tunnel.Transport
		flag, sockets, want string
	}{
		{tunnel.TCPReality, "t", `LISTEN 0 4096 *:34567 *:* users:(("xray",pid=4)) v6only:0`, "dual"},
		{tunnel.Hysteria2, "u", `UNCONN 0 0 [::]:34567 [::]:* users:(("xray",pid=4)) v6only:0`, "dual"},
		{tunnel.TCPReality, "t", `LISTEN 0 4096 0.0.0.0:34567 0.0.0.0:* users:(("xray",pid=4))`, "ipv4"},
		{tunnel.TCPReality, "t", `LISTEN 0 4096 *:34567 *:* users:(("other",pid=4)) v6only:0`, ""},
		{tunnel.TCPReality, "t", `LISTEN 0 4096 127.0.0.1:34567 0.0.0.0:* users:(("xray",pid=4,fd=5))`, ""},
		{tunnel.TCPReality, "t", `LISTEN 0 4096 *:3456 *:* users:(("xray",pid=4)) v6only:0`, ""},
		{tunnel.TCPReality, "t", `LISTEN 0 4096 *:34567 *:* users:(("xray",pid=4)) v6only:1`, ""},
		{tunnel.Hysteria2, "u", `UNCONN 0 0 [::1]:34567 [::]:* users:(("xray",pid=4)) v6only:0`, ""},
	} {
		cmd := exec.Command("/bin/sh", "-c", `systemctl(){ :; }; sleep(){ :; }; ss(){ [ "$1" = "-Hlne${FLAG}p" ] && [ "$2" = 'sport = :34567' ] && echo "$SOCKETS"; }
`+workingPortCheck(tc.transport, 34567))
		cmd.Env = []string{"FLAG=" + tc.flag, "SOCKETS=" + tc.sockets, "PATH=/usr/bin:/bin"}
		out, err := cmd.CombinedOutput()
		if (err == nil) != (tc.want != "") || strings.TrimSpace(string(out)) != tc.want {
			t.Errorf("%s: %q %v", tc.sockets, out, err)
		}
	}
}

func TestSSHMoveEligibility(t *testing.T) {
	for _, tc := range []struct {
		mode, key string
		port      int
		want      bool
	}{
		{"auto", "key", 22, true}, {"legacy", "key", 22, true}, {"", "key", 22, false}, {"auto", "key", 2222, false}, {"legacy", "", 22, false},
	} {
		if shouldMoveSSH(tc.mode, tc.port, tc.key) != tc.want {
			t.Errorf("%+v", tc)
		}
	}
}

func TestInstallationSSHPeer(t *testing.T) {
	for raw, want := range map[string]string{"2001:db8::5 2000 2001:db8::3 22\n[]": "2001:db8::5", "::ffff:192.0.2.1 2345 192.0.2.3 22": "192.0.2.1", "oops 22 192.0.2.1 22": "", ":: 1 :: 2": "", "fe80::1%lo 1 ::1 2": ""} {
		if got, _ := installationPeers(raw); got != want {
			t.Errorf("%q: %q", raw, got)
		}
	}
	if scpTarget("root", "2001:db8::1", "/tmp/file") != "root@[2001:db8::1]:/tmp/file" || scpTarget("root", "192.0.2.1", "/tmp/file") != "root@192.0.2.1:/tmp/file" {
		t.Fatal("wrong scp host")
	}
}
