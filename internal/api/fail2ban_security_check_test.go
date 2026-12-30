package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/auth"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestNodeSecurityCheck(t *testing.T) {
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "test.local")
	for _, n := range []store.Node{{ID: "wanted", Host: "node.example", SSHPort: 32123, Port: 443, Tunnel: "hysteria2", Enabled: true}, {ID: "other", Host: "node.example", SSHPort: 22}} {
		if err := st.UpsertNode(n); err != nil {
			t.Fatal(err)
		}
	}
	d := t.TempDir()
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(py, d+"/python3"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", d)
	t.Setenv("LOG", d+"/log")
	for _, name := range []string{"ssh", "systemctl", "fail2ban-client", "ufw", "ip", "nft"} {
		if err = os.WriteFile(d+"/"+name, []byte(`#!/bin/sh
case "${0##*/}" in
 ssh)
  echo ssh >> "$LOG"
  case "$*" in *'-p 32123 '*'HostKeyAlias=[node.example]:32123 '*'StrictHostKeyChecking=yes '*'root@node.example '*) ;; *) exit 20;; esac
  for remote do :; done
  [ "$MODE" != down ] || exit 255
  export SSH_CONNECTION='192.0.2.1 5555 10.1.1.1 32123'
  if [ "$MODE" = mismatch ]; then export SSH_CONNECTION='192.0.2.1 5555 10.1.1.1 22';fi
  if [ "$MODE" = missing ]; then unset SSH_CONNECTION;fi
  exec /bin/sh -c "$remote";;
esac
case "${0##*/} $*" in
 'systemctl is-active --quiet fail2ban') exit 0;;
 'systemctl is-enabled fail2ban') echo enabled;;
 'fail2ban-client status sshd') echo 'Currently banned: 1'; echo 'Banned IP list: 192.0.2.8';;
 'nft -j list tables') echo '{"nftables":[{"table":{"family":"inet","name":"f2b-table"}}]}';;
 'nft -j list table inet f2b-table') echo '{"nftables":[
 {"chain":{"family":"inet","table":"f2b-table","name":"f2b-chain","hook":"input","type":"filter"}},
 {"set":{"family":"inet","table":"f2b-table","name":"addr-set-sshd","type":"ipv4_addr","elem":["192.0.2.8"]}},
 {"rule":{"family":"inet","table":"f2b-table","chain":"f2b-chain","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":32123}},{"match":{"op":"in","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@addr-set-sshd"}},{"drop":null}]}}]}';;
 'fail2ban-client get sshd actions') echo 'actions: nftables-multiport';;
 'fail2ban-client get sshd action nftables-multiport port') if [ "$MODE" = stale ];then echo 22;else echo 32123;fi;;
 'fail2ban-client get sshd action nftables-multiport protocol')
   case "$MODE" in udp) echo udp;; unknown) echo tcp; exit 1;; *) echo tcp;; esac;;
 'ip -j addr show up') echo '[{"addr_info":[{"family":"inet","local":"127.0.0.1","scope":"host"},{"family":"inet6","local":"::1","scope":"host"}]},{"addr_info":[{"family":"inet","local":"10.1.1.1","scope":"global"},{"family":"inet6","local":"fe80::a","scope":"link"}]}]';;
 'ufw status verbose') echo 'Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
80/tcp ALLOW IN Anywhere
443/tcp ALLOW IN Anywhere
32123/tcp ALLOW IN 192.0.2.1
10.1.1.1 443/udp ALLOW IN 192.0.2.1'
 [ "$MODE" != denied ];;
 *) echo unexpected >> "$LOG"; exit 99;;
esac`), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, mode := range []string{"ok", "stale", "udp", "unknown", "denied", "down", "mismatch", "missing", "invalid"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("MODE", mode)
			os.Remove(d + "/log")
			if mode == "invalid" {
				if _, err := st.DB().Exec(`UPDATE nodes SET ssh_port=0 WHERE id='wanted'`); err != nil {
					t.Fatal(err)
				}
			}
			w := httptest.NewRecorder()
			srv.fail2banStatus(w, httptest.NewRequest("GET", "/api/fail2ban?node=wanted", nil))
			trace, _ := os.ReadFile(d + "/log")
			if (mode == "invalid" && len(trace) > 0) || (mode != "invalid" && string(trace) != "ssh\n") {
				t.Fatal(string(trace))
			}
			if mode == "down" || mode == "mismatch" || mode == "missing" || mode == "invalid" {
				if w.Code < 400 || strings.Contains(w.Body.String(), `"protected":true`) {
					t.Fatal(w.Code, w.Body)
				}
				return
			}
			var got struct {
				Node               string
				Running, Protected bool
				Banned             []string
				UFW                struct {
					OK     bool
					Detail string
				}
			}
			wantProtected := mode != "stale" && mode != "udp" && mode != "unknown"
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Node != "wanted" || got.Protected != wantProtected || !got.Running || len(got.Banned) != 1 || got.UFW.OK != (mode != "denied") || got.UFW.Detail == "" {
				t.Fatal(w.Code, w.Body)
			}
		})
	}
}

func TestDoctorRepairMasterSecurity(t *testing.T) {
	st := testStoreAPI(t)
	st.SetSetting("ssh_port", "32123")
	srv := NewServer(st, nil, "test", "test.local")
	au := auth.New(st)
	srv.SetAuth(au)
	if _, err := au.EnsureAdmin("owner", "fixture"); err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	if !au.Login(login, httptest.NewRequest("POST", "/", nil), "owner", "fixture") {
		t.Fatal("login")
	}
	stubMasterProtection(t)
	for _, port := range []string{"22", "32123"} {
		t.Setenv("PORT", port)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/doctor/fix", strings.NewReader(`{"id":"f2b"}`))
		req.AddCookie(login.Result().Cookies()[0])
		srv.doctorFix(rec, req)
		if strings.Contains(rec.Body.String(), `"ok":true`) != (port == "32123") || port == "22" && !strings.Contains(rec.Body.String(), "32123") {
			t.Fatal(rec.Body)
		}
	}
}

func stubMasterProtection(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	t.Setenv("PATH", d)
	t.Setenv("LOG", d+"/log")
	t.Setenv("ACTIVE", d+"/active")
	for _, name := range []string{"systemctl", "fail2ban-client"} {
		if err := os.WriteFile(d+"/"+name, []byte(`#!/bin/sh
echo "$*" >> "$LOG"
case "$*" in
 'is-active --quiet fail2ban') [ -f "$ACTIVE" ] || exit 3;;
 'enable --now fail2ban') : > "$ACTIVE";;
 'is-enabled fail2ban') echo enabled;;
 'status sshd') exit 0;;
 'get sshd actions') echo 'actions: iptables-multiport';;
 'get sshd action iptables-multiport port') echo "$PORT";;
 'get sshd action iptables-multiport protocol') echo tcp;;
 *) exit 99;;
esac`), 0700); err != nil {
			t.Fatal(err)
		}
	}
	return d
}
