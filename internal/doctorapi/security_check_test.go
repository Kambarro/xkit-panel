package doctorapi

import (
	"context"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDoctorSSHProtection(t *testing.T) {
	st := camoStore(t)
	st.SetSetting("ssh_port", "32123")
	d := t.TempDir()
	t.Setenv("PATH", d)
	for _, name := range []string{"systemctl", "fail2ban-client", "nft", "ss"} {
		if err := os.WriteFile(d+"/"+name, []byte(`#!/bin/sh
case "$*" in
 'is-active --quiet fail2ban') exit 0;;
 'status sshd') echo 'Currently banned: 1'; echo 'Banned IP list: 192.0.2.9';;
 'is-enabled fail2ban') echo enabled;;
 'get sshd actions') echo "actions: $ACTION";;
 "get sshd action $ACTION port") echo "$PORT";;
 "get sshd action $ACTION protocol") echo tcp;;
 '-H -ltnpe -O') echo 'LISTEN 0 128 0.0.0.0:32123 0.0.0.0:* users:(("sshd",pid=7,fd=4))';;
 '-j list tables') echo '{"nftables":[{"table":{"family":"inet","name":"f2b-table"}}]}';;
 '-j list table inet f2b-table') printf '{"nftables":[
 {"chain":{"family":"inet","table":"f2b-table","name":"f2b-chain","hook":"input","type":"filter"}},
 {"set":{"family":"inet","table":"f2b-table","name":"addr-set-sshd","type":"ipv4_addr","elem":["192.0.2.9"]}},
 {"rule":{"family":"inet","table":"f2b-table","chain":"f2b-chain","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":%s}},{"match":{"op":"in","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@addr-set-sshd"}},{"drop":null}]}}]}' "$PORT";;
 *) exit 1;;
esac`), 0700); err != nil {
			t.Fatal(err)
		}
	}
	a := New(Deps{Store: st, SSH: func(string, string) (string, error) {
		return `[{"id":"ufw","status":"ok","detail":"legacy"},{"id":"disk","status":"ok"}]`, nil
	}})
	// An action with the right port but no verified kernel enforcement is not enough.
	for _, tc := range []struct{ action, port, status, detail string }{
		{"iptables-multiport", "32123", "warn", "не подтверждено"},
		{"iptables-multiport", "22", "warn", "32123"},
		{"nftables", "32123", "ok", "32123"},
		{"nftables", "22", "warn", "32123"},
	} {
		t.Setenv("PORT", tc.port)
		t.Setenv("ACTION", tc.action)
		found := false
		for _, c := range a.Checks() {
			if c.Detail == "legacy" {
				t.Error("legacy UFW accepted")
			}
			if c.ID == "f2b" {
				found = true
				if c.Fixable || c.Status != tc.status || !strings.Contains(c.Detail, tc.detail) {
					t.Errorf("%+v", c)
				}
			}
		}
		if !found {
			t.Fatal("missing f2b")
		}
	}
}

func TestDoctorNodeSecurityBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		nodes := []store.Node{{ID: "off"}, {ID: "fast", Enabled: true}}
		for i := range 15 {
			nodes = append(nodes, store.Node{ID: string(rune('a' + i)), Enabled: true})
		}
		var starts atomic.Int32
		a := New(Deps{CheckNodeSecurity: func(ctx context.Context, id string) (securityapi.NodeSecurity, error) {
			if id == "off" {
				t.Error("disabled node")
			}
			starts.Add(1)
			if id != "fast" {
				<-ctx.Done()
			}
			return securityapi.NodeSecurity{Node: id, Fail2banState: securityapi.Fail2banState{Protected: true, Detail: "ok"}, UFW: securityapi.NodeFirewall{OK: true, Detail: "ok"}}, nil
		}})
		start := time.Now()
		checks := a.nodeSecurityChecks(nodes)
		if time.Since(start) > 16*time.Second || starts.Load() > 9 || len(checks) != 32 {
			t.Fatal(time.Since(start), starts.Load(), len(checks))
		}
		for i, c := range checks {
			if (i < 2) != (c.Status == "ok") || c.Fixable || c.Detail == "" {
				t.Fatal(i, c)
			}
		}
	})
}
