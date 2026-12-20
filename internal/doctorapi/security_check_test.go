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
	for _, name := range []string{"systemctl", "fail2ban-client"} {
		if err := os.WriteFile(d+"/"+name, []byte(`#!/bin/sh
case "$*" in
 'is-active --quiet fail2ban'|'status sshd') exit 0;;
 'is-enabled fail2ban') echo enabled;;
 'get sshd actions') echo 'actions: iptables-multiport';;
 'get sshd action iptables-multiport port') echo "$PORT";;
 'get sshd action iptables-multiport protocol') echo tcp;;
 *) exit 1;;
esac`), 0700); err != nil {
			t.Fatal(err)
		}
	}
	a := New(Deps{Store: st, SSH: func(string, string) (string, error) {
		return `[{"id":"ufw","status":"ok","detail":"legacy"},{"id":"disk","status":"ok"}]`, nil
	}})
	for _, port := range []string{"32123", "22"} {
		t.Setenv("PORT", port)
		found := false
		for _, c := range a.Checks() {
			if c.Detail == "legacy" {
				t.Error("legacy UFW accepted")
			}
			if c.ID == "f2b" {
				found = true
				if c.Fixable || (c.Status == "ok") != (port == "32123") || !strings.Contains(c.Detail, "32123") {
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
