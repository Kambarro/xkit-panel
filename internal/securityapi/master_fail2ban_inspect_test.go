package securityapi

import (
	"os"
	"strings"
	"testing"
)

func TestFail2banNodeEvidence(t *testing.T) {
	const jail = "192.0.2.3 2001:0db8::8"
	const members = "2001:db8:0:0::8 192.0.2.3"
	const duplicates = "2001:db8::8 2001:0db8::8"
	for _, tc := range []struct{ name, banned, members, code string }{
		{"normalized-reordered", jail, members, ""},
		{"different", jail, "192.0.2.4 2001:db8::8", "f2b_bans"},
		{"different-family", jail, "::ffff:192.0.2.3 2001:db8::8", "f2b_bans"},
		{"duplicate-member", jail, duplicates, "f2b_bans"},
		{"duplicate-jail", duplicates, members, "f2b_bans"},
		{"duplicate-both", duplicates, duplicates, "f2b_bans"},
		{"invalid-member", jail, "192.0.2.3 bad", "f2b_bans"},
		{"zoned-member", jail, "192.0.2.3 2001:db8::8%eth0", "f2b_bans"},
		{"spoofed-action", jail, members, "f2b_nft"},
		{"ambiguous-action", jail, members, "f2b_nft"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Fail2banSnapshot{
				ServiceActive: true, Enabled: true, JailActive: true,
				Status: "Currently banned: 2\nBanned IP list: " + tc.banned,
				NFT:    "verified", NFTAction: "nftables-multiport", Members: strings.Fields(tc.members),
				Ports: map[string]string{"nftables-multiport": "22", "iptables": "22"},
				TCP:   map[string]bool{"nftables-multiport": true, "iptables": true},
			}
			switch tc.name {
			case "spoofed-action":
				r.NFTAction = "iptables"
			case "ambiguous-action":
				r.Ports["nftables"], r.TCP["nftables"] = "22", true
			}
			if s := r.Check(22); s.Protected != (tc.code == "") || s.RepairBlock != tc.code || s.Repairable {
				t.Fatalf("want %q: %+v", tc.code, s)
			}
		})
	}
}

func TestMasterFail2banEvidence(t *testing.T) {
	d := repairFixture(t)
	putRepair(t, d+"/new", "")
	putRepair(t, d+"/fail2ban-client", `#!/bin/sh
case "$*" in
 'status sshd') printf '%s\n' "$STATUS";;
 'get sshd actions') echo "${ACTIONS:-nftables}";;
 'get sshd action nftables port') echo "${PORTS:-32123,22}";;
 'get sshd action nftables _startOnDemand') echo true;;
 'get logtarget') echo STDOUT;;
 'get sshd action iptables port') echo 32123;;
 'get sshd action '*' protocol') echo tcp;;
 *) exit 1;;
esac`)
	putRepair(t, d+"/nft", `#!/bin/sh
case "$*" in
 '-j list tables') echo '{"nftables":[{"table":{"family":"inet","name":"f2b-table"}}]}';;
 '-j list table inet f2b-table') echo "$RULES";;
 *) exit 1;;
esac`)
	const v4 = `{"set":{"family":"inet","table":"f2b-table","name":"addr-set-sshd","type":"ipv4_addr","elem":["192.0.2.3"]}},
 {"rule":{"family":"inet","table":"f2b-table","chain":"f2b-chain","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"set":[22,32123]}}},{"match":{"op":"in","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@addr-set-sshd"}},{"drop":null}]}}`
	v6 := strings.NewReplacer("ipv4_addr", "ipv6_addr", "addr-set", "addr6-set", `"ip"`, `"ip6"`, "192.0.2.3", "2001:db8::8").Replace(v4)
	rules := `{"nftables":[{"chain":{"family":"inet","table":"f2b-table","name":"f2b-chain","hook":"input","type":"filter"}},` + v4 + `,` + v6 + `]}`
	t.Setenv("STATUS", "Currently banned: 2\nBanned IP list: 192.0.2.3 2001:db8::8")
	t.Setenv("ACTIONS", "nftables")
	t.Setenv("PORTS", "32123,22")
	for _, tc := range []struct{ name, old, next, code, family string }{
		{"verified", "", "", "", ""},
		{"canonical", "", "", "", ""},
		{"missing-v4", "192.0.2.3", "192.0.2.4", "f2b_bans", "IPv4"},
		{"missing-v6", "2001:db8::8", "2001:db8::9", "f2b_bans", "IPv6"},
		{"extra-v6", "2001:db8::8", `2001:db8::8","2001:db8::9`, "f2b_bans", "IPv6"},
		{"cross-family", "", "", "f2b_bans", "IPv4"},
		{"unknown-count", "", "", "f2b_bans", ""},
		{"mixed", "[22,32123]", "[22]", "f2b_policy", ""},
		{"wrong-port", "[22,32123]", "[22]", "f2b_port", ""},
		{"wrong-table", `"table":"f2b-table"`, `"table":"other"`, "f2b_nft", ""},
		{"wrong-family", `"family":"inet"`, `"family":"ip6"`, "f2b_nft", ""},
		{"output", "input", "output", "f2b_nft", ""},
		{"wrong-type", "ipv4_addr", "ipv6_addr", "f2b_nft", ""},
		{"wrong-src", "saddr", "daddr", "f2b_nft", ""},
		{"wrong-set", "@addr-set-sshd", "@other", "f2b_nft", ""},
		{"accept", "drop", "accept", "f2b_nft", ""},
		{"malformed-reject", `"drop":null`, `"reject":false`, "f2b_nft", ""},
		{"no-rules", "", "", "f2b_nft_absent", ""},
		{"orphan-failed", "", "", "f2b_action_failed", ""},
		{"orphan-retained-failed", "", "", "f2b_action_failed", ""},
		{"orphan-retained", "", "", "f2b_nft_absent", ""},
		{"orphan-zero", "", "", "f2b_nft", ""},
		{"invalid-verdict", `"drop":null`, `"drop":null,"accept":null`, "f2b_nft", ""},
		{"udp", "tcp", "udp", "f2b_nft", ""},
		{"sport", "dport", "sport", "f2b_nft", ""},
		{"loopback", "", "", "ssh_listener", ""},
		{"loopback-v6", "", "", "ssh_listener", ""},
		{"file-only", "", "", "ssh_listener", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := strings.ReplaceAll(rules, tc.old, tc.next)
			switch tc.name {
			case "no-rules", "orphan-failed", "orphan-retained-failed", "orphan-retained", "orphan-zero":
				var elem string
				if strings.Contains(tc.name, "retained") {
					elem = `,"elem":["192.0.2.3"]`
					t.Setenv("STATUS", "Currently banned: 1\nBanned IP list: 192.0.2.3")
				}
				table = `{"nftables":[{"chain":{"family":"inet","table":"f2b-table","name":"f2b-chain","hook":"input","type":"filter"}},{"set":{"family":"inet","table":"f2b-table","name":"addr-set-sshd","type":"ipv4_addr"` + elem + `}}]}`
				if tc.name == "orphan-zero" {
					t.Setenv("STATUS", "Currently banned: 0")
				}
				if strings.HasSuffix(tc.name, "-failed") {
					putRepair(t, d+"/journalctl", `#!/bin/sh
echo "fail2ban.actions [19]: ERROR Failed to execute ban jail 'sshd' action 'nftables' info 'ActionInfo({'ip': '192.0.2.3', 'family': 'inet4'})': Error banning 192.0.2.3"`)
					t.Cleanup(func() { os.Remove(d + "/journalctl") })
				}
			case "cross-family":
				table = strings.NewReplacer("2001:db8::8", "192.0.2.3", "192.0.2.3", "2001:db8::8").Replace(table)
			case "canonical":
				t.Setenv("STATUS", "Currently banned: 2\nBanned IP list: 192.0.2.3 2001:0db8::8")
			case "unknown-count":
				t.Setenv("STATUS", "")
			case "mixed":
				t.Setenv("ACTIONS", "nftables, iptables")
				t.Setenv("PORTS", "22")
			case "loopback", "loopback-v6", "file-only":
				host := "127.0.0.1"
				if tc.name == "loopback-v6" {
					host = "[::1]"
				}
				ss, e := os.ReadFile(d + "/ss")
				if e != nil {
					t.Fatal(e)
				}
				t.Cleanup(func() { putRepair(t, d+"/ss", string(ss)) })
				putRepair(t, d+"/ss", strings.ReplaceAll(string(ss), "[::]:32123", host+":32123"))
			}
			t.Setenv("RULES", table)
			s := inspectMasterAt(t.Context(), "32123", d, "")
			if tc.name == "file-only" {
				s = inspectMaster(t.Context(), nil, "")
			}
			if s.Protected != (tc.code == "") || s.RepairBlock != tc.code || s.Repairable || !strings.Contains(s.Detail, tc.family) {
				t.Fatalf("want %s %s: %+v", tc.code, tc.family, s.Fail2banState)
			}
		})
	}
}
