package doctorapi

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

func TestRepairHintNode(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"ufw_ipv6", "ufw_ipv6"}, {"ufw_scope", "ufw_scope"}, {"ufw_tunnel", "ufw_tunnel"}, {"ufw_rules", "ufw_rules"}, {"ufw_inventory", "ufw_inventory"}, {"unknown.example.org", "ufw_check"}, {"error", "ufw_ssh"}, {"ready", ""}, {"ok", ""},
	} {
		a := New(Deps{CheckNodeSecurity: func(_ context.Context, id string) (securityapi.NodeSecurity, error) {
			if tc.input == "error" {
				return securityapi.NodeSecurity{}, errors.New("private.example.org")
			}
			return securityapi.NodeSecurity{Node: id, UFW: securityapi.NodeFirewall{RepairBlock: tc.input, Repairable: tc.input == "ready", OK: tc.input == "ok"}}, nil
		}})
		u := a.nodeSecurityChecks([]store.Node{{ID: "edge", Enabled: true}})[1]
		if u.Fixable != (tc.input == "ready") || u.Repairable != u.Fixable {
			t.Fatal(tc, u)
		}
		data, err := json.Marshal(u)
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			Hint *struct{ Code, RU, EN string } `json:"repair_hint"`
		}
		if err = json.Unmarshal(data, &result); err != nil {
			t.Fatal(err)
		}
		hint := result.Hint
		if tc.want == "" {
			if hint != nil {
				t.Fatal(tc, hint)
			}
			continue
		}
		if hint == nil || hint.Code != tc.want || hint.RU == "" || hint.EN == "" || strings.Contains(string(data), "example.org") {
			t.Errorf("%s: %s", tc.input, data)
		}
	}
}

func TestRepairHintServiceUnknown(t *testing.T) {
	d := t.TempDir()
	t.Setenv("PATH", d)
	for _, name := range []string{"systemctl", "fail2ban-client"} {
		if err := os.WriteFile(d+"/"+name, []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	c := fail2banCheck(camoStore(t))
	if c.Fixable || c.RepairHint == nil || c.RepairHint.Code != "f2b_check" {
		t.Fatalf("service status unknown: %+v", c)
	}
}

func TestRepairHintMaster(t *testing.T) {
	for _, code := range []string{"ssh_listener", "ssh_socket", "ssh_port", "f2b_policy", "f2b_jail", "f2b_nft", "f2b_bans", "f2b_pending", "f2b_check"} {
		c := masterSecurityCheck(securityapi.Fail2banState{ServiceActive: code != "f2b_check", RepairBlock: code})
		if c.Fixable || c.RepairHint == nil || c.RepairHint.Code != code || c.RepairHint.RU == "" || c.RepairHint.EN == "" {
			t.Error(code, c)
		}
	}
	for _, state := range []securityapi.Fail2banState{{ServiceActive: true, Repairable: true}, {ServiceActive: true, Protected: true}, {}} {
		c := masterSecurityCheck(state)
		if c.RepairHint != nil || c.Repairable != state.Repairable || c.Fixable == state.Protected {
			t.Fatal(c)
		}
	}
}
