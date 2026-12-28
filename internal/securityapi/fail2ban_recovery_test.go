package securityapi

import (
	"os"
	"strings"
	"testing"
)

func TestFail2banDependencyRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, ban, other, want string
		install                bool
	}{
		{"no-session", "", "", "SSH", false},
		{"peer", "192.0.2.1", "", "управления", false},
		{"master-v6", "2001:db8::5", "2001:db8::5", "управления", false},
		{"other-session", "192.0.2.6", "", "управления", false},
		{"unreadable", "invalid", "", "бан", false},
		{"wrong-port", "", "", "порт", false},
		{"missing-rule", "203.0.113.7", "", "активные баны", true},
		{"pending", "", "", "первого бана", true},
		{"no-listener", "", "", "SSH", false},
		{"late-ban", "", "", "управления", true},
		{"verified", "203.0.113.7", "", "", true},
		{"node-omitted", "2001:db8::5", "", "мастера", false},
		{"node-banned", "2001:db8::5", "2001:db8::5", "управления", false},
		{"node-mismatch", "", "2001:db8::5", "мастера", false},
		{"node-verified", "", "2001:db8::5", "первого бана", true},
		{"unknown-role", "", "", "мастера", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := installFixture(t)
			t.Setenv("SSH_CONNECTION", "192.0.2.1 5555 192.0.2.2 32022")
			if tc.name == "no-session" {
				t.Setenv("SSH_CONNECTION", "")
			}
			t.Setenv("SCENARIO", tc.name)
			t.Setenv("BANNED", tc.ban)
			putRepair(t, d+"/active", "")
			putRepair(t, d+"/ss", `#!/bin/sh
case "$*" in
 '-H -ltnpe -O') [ "$SCENARIO" != no-listener ] && echo 'LISTEN 0 128 0.0.0.0:32022 0.0.0.0:* users:(("sshd",pid=7,fd=4))';;
 '-Htnp state established') echo '0 0 192.0.2.2:32022 192.0.2.1:5555 users:(("sshd-session",pid=7,fd=4))'
 echo '0 0 192.0.2.2:32022 192.0.2.6:5556 users:(("sshd",pid=8,fd=4))';;
 *) exit 99;;
esac`)
			putRepair(t, d+"/fail2ban-client", `#!/bin/sh
if [ "$SCENARIO" = late-ban ] && [ -f nft ];then BANNED=192.0.2.1;fi
case "$*" in
 status) echo 'Status'; echo '|- Number of jail: 1';echo 'Jail list: sshd';;
 'get sshd ignoreip') echo 'These IP addresses/networks are ignored:'; echo '|- 127.0.0.0/8'; echo '|- ::1'; if [ "$SCENARIO" = node-mismatch ];then echo '|- 192.0.2.9';else echo '|- 2001:db8::5';fi;;
 'get sshd banip') echo "$BANNED";;
 'status sshd') if [ -n "$BANNED" ]; then echo 'Currently banned: 1';else echo 'Currently banned: 0';fi;echo "Banned IP list: $BANNED";;
 'get sshd action nftables-multiport port') if [ "$SCENARIO" = wrong-port ];then echo 22;else echo 32022;fi;;
 *) exec ./client "$@";;
esac`)
			if tc.name == "verified" {
				putRepair(t, d+"/nft-stub", `#!/bin/sh
case "$*" in
 '-j list tables') echo '{"nftables":[{"table":{"family":"inet","name":"f2b-table"}}]}';;
 '-j list table inet f2b-table') echo '{"nftables":[
 {"chain":{"family":"inet","table":"f2b-table","name":"f2b-chain","hook":"input","type":"filter"}},
 {"set":{"family":"inet","table":"f2b-table","name":"addr-set-sshd","type":"ipv4_addr","elem":["203.0.113.7"]}},
 {"rule":{"family":"inet","table":"f2b-table","chain":"f2b-chain","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":32022}},{"match":{"op":"in","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@addr-set-sshd"}},{"drop":null}]}}]}';;
 *) exit 99;;
esac`)
			}
			addresses := []string{"192.0.2.1"}
			if tc.other != "" {
				addresses = append(addresses, tc.other)
			}
			if err := os.MkdirAll(d+"/jail.d", 0700); err != nil {
				t.Fatal(err)
			}
			orig := masterFail2banDir
			masterFail2banDir = d
			t.Cleanup(func() { masterFail2banDir = orig })
			originalPort := masterPortFile
			masterPortFile = func() string { return "32022" }
			t.Cleanup(func() { masterPortFile = originalPort })
			if strings.HasPrefix(tc.name, "node-") || tc.name == "unknown-role" {
				masterPortFile = func() string { return "" }
				if tc.name != "unknown-role" {
					putRepair(t, d+"/jail.d/xkit-node-sshd.local", "# XKIT node\n[sshd]\nport = 32022\nignoreip = 127.0.0.1/8 ::1 2001:db8::5\n")
				}
			}
			err := RepairFail2banNFT(t.Context(), addresses)
			log, _ := os.ReadFile(d + "/log")
			if strings.Contains(string(log), "apt-get install") != tc.install || (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("install=%t want=%s: %v", strings.Contains(string(log), "apt-get install"), tc.want, err)
			}
		})
	}
}
