package nodesapi

import (
	"os"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestNodeSecurityNFT(t *testing.T) {
	d := t.TempDir()
	t.Setenv("PATH", d)
	if err := os.Symlink("/usr/bin/python3", d+"/python3"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ssh", "systemctl", "fail2ban-client", "ip", "ufw", "nft", "journalctl"} {
		err := os.WriteFile(d+"/"+name, []byte(`#!/bin/sh
case "${0##*/} $*" in
 ssh\ *) for remote do :; done; export SSH_CONNECTION='192.0.2.1 5555 10.1.1.1 32123'; exec /bin/sh -c "$remote";;
 'systemctl is-active --quiet fail2ban') if [ "$MODE" = dbus ];then exit 1;fi;exit 0;;
 'systemctl is-enabled fail2ban') echo enabled;;
 'fail2ban-client status sshd') if [ "$MODE" = pending ];then echo 'Currently banned: 0';else echo 'Currently banned: 1'; echo 'Banned IP list: 192.0.2.8';fi;;
 'fail2ban-client get sshd actions') echo 'actions: nftables-multiport';;
 'fail2ban-client get sshd action nftables-multiport port') if [ "$MODE" = stale ];then echo 22;else echo 32123;fi;;
 'fail2ban-client get sshd action nftables-multiport protocol') echo tcp;;
 'fail2ban-client get sshd action nftables-multiport _startOnDemand') echo True;;
 'fail2ban-client get sshd action nftables-multiport actionstart_on_demand') echo true;;
 'fail2ban-client get logtarget') echo STDOUT;;
 'journalctl -b -u fail2ban.service --since=-5min -n 100 --no-pager -o cat')
   jail=sshd; ip=192.0.2.8; act=nftables-multiport
   case $MODE in unrelated) jail=apache;; wrong-ip) ip=192.0.2.7;; other-action) act=mail;; failed|timestamp|recovered|denied-log) ;; *) exit 1;; esac
   if [ "$MODE" = timestamp ];then printf '2026-01-02 12:34:56,123 ';fi
   echo "fail2ban.actions [19]: ERROR Failed to execute ban jail '$jail' action '$act' info 'ActionInfo({'ip': '$ip', 'family': 'inet4'})': Error banning $ip"
   [ "$MODE" != recovered ] || echo "fail2ban.actions [19]: NOTICE [sshd] Ban $ip"
   [ "$MODE" != denied-log ];;
 'ip -j addr show up') echo '[]';;
 'ufw status verbose') echo 'Status: inactive';;
 'nft -j list tables') case $MODE in absent|pending|failed|timestamp|unrelated|wrong-ip|other-action|recovered|denied-log) echo '{"nftables":[]}';; denied) exit 1;; *) echo '{"nftables":[{"table":{"family":"inet","name":"f2b-table"}}]}';; esac;;
 'nft -j list table inet f2b-table')
   ip=192.0.2.8; [ "$MODE" != bans ] || ip=192.0.2.9
   printf '{"nftables":[{"chain":{"family":"inet","table":"f2b-table","name":"f2b-chain","hook":"input","type":"filter"}},{"set":{"family":"inet","table":"f2b-table","name":"addr-set-sshd","type":"ipv4_addr","elem":["%s"]}},{"rule":{"family":"inet","table":"f2b-table","chain":"f2b-chain","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":32123}},{"match":{"op":"in","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@addr-set-sshd"}},{"drop":null}]}}]}' "$ip";;
 *) echo "$*" >> "$PATH/unexpected";exit 1;;
esac`), 0700)
		if err != nil {
			t.Fatal(err)
		}
	}
	n := store.Node{ID: "a", Host: "node.example", SSHPort: 32123, Port: 443, Tunnel: "hysteria2"}
	for _, tc := range []struct{ mode, want string }{
		{"ok", ""},
		{"pending", "f2b_pending"},
		{"stale", "f2b_port"},
		{"absent", "f2b_nft_absent"},
		{"denied", "f2b_nft"},
		{"bans", "f2b_bans"},
		{"unrelated", "f2b_nft_absent"},
		{"wrong-ip", "f2b_nft_absent"},
		{"other-action", "f2b_nft_absent"},
		{"denied-log", "f2b_nft_absent"},
		{"recovered", "f2b_nft_absent"},
		{"failed", "f2b_action_failed"},
		{"timestamp", "f2b_nft_absent"},
		{"dbus", "f2b_check"},
		{"missing", "f2b_nft_missing"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Setenv("MODE", tc.mode)
			if tc.mode == "missing" {
				if err := os.Remove(d + "/nft"); err != nil {
					t.Fatal(err)
				}
			}
			s, err := new(API).CheckNodeSecurity(t.Context(), n)
			if err != nil || s.Running != (tc.mode != "dbus") || s.Protected != (tc.want == "") || s.RepairBlock != tc.want || s.Repairable || !strings.Contains(s.UFW.Detail, "выключен") {
				t.Fatal(err, s)
			}
		})
	}
	if b, e := os.ReadFile(d + "/unexpected"); !os.IsNotExist(e) {
		t.Fatal(string(b), e)
	}
}
