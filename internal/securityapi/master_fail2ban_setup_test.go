package securityapi

import (
	"os"
	"strings"
	"testing"
)

func TestMasterSetupConvergence(t *testing.T) {
	for _, tc := range []struct {
		name, seq string
		ok        bool
		min, max  int
	}{
		{"catches-up", "xoxoo", true, 5, 6},
		{"not-once", "oxxxxx", false, 2, 6},
		{"first-ban", "aoo", true, 3, 6},
		{"persistent", "xxxxxx", false, 2, 6},
		{"drift", "doo", false, 1, 1},
		{"failure", "foo", false, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := repairFixture(t)
			putRepair(t, d+"/new", "")
			if err := os.Mkdir(d+"/orig", 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(d+"/nft", d+"/orig/nft"); err != nil {
				t.Fatal(err)
			}
			t.Setenv("SEQ", tc.seq)
			putRepair(t, d+"/nft", `#!/bin/sh
[ "$*" = '-j list table inet f2b-table' ] || exec "$D/orig/nft" "$@"
i=$(/bin/cat "$D/count" 2>/dev/null || echo 0)
i=$((i+1)); echo "$i" > "$D/count"
case $(printf %s "$SEQ" | /usr/bin/cut -c "$i") in
 o) exec "$D/orig/nft" "$@";;
 d) MODE=stale exec "$D/orig/nft" "$@";;
 a) echo '{"nftables":[]}';;
 f|x) "$D/orig/nft" "$@" | /bin/sed 's/"elem":\[[^]]*\]/"elem":[]/' ;;
 *) exit 99;;
esac`)
			if tc.name == "failure" {
				putRepair(t, d+"/journalctl", `#!/bin/sh
ip=$("$D/fail2ban-client" status sshd | /usr/bin/awk '/Banned IP list/{print $4}')
echo "fail2ban.actions [7]: ERROR Failed to execute ban jail 'sshd' action 'nftables-multiport' info 'ActionInfo({'ip': '$ip'"`)
			}
			err := verifyMasterSetup(t.Context(), "32123,22")
			trace, _ := os.ReadFile(d + "/trace")
			count := strings.Count(string(trace), "fail2ban-client status sshd\n")
			if tc.name == "failure" {
				count--
			}
			if (err == nil) != tc.ok || count < tc.min || count > tc.max {
				t.Fatalf("unexpected result: success=%t snapshots=%d", err == nil, count)
			}
		})
	}
}
