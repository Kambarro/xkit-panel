package securityapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func masterFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	t.Setenv("TRACE", dir+"/log")
	t.Setenv("ACTIONS", "iptables-multiport, mail")
	t.Setenv("PROTOCOL", "tcp")
	t.Setenv("PROTO_DENIED", "0")
	for _, name := range []string{"systemctl", "fail2ban-client"} {
		if err := os.WriteFile(dir+"/"+name, []byte(`#!/bin/sh
echo "$*" >> "$TRACE"
case "$*" in
 'is-active --quiet fail2ban') exit "${SERVICE:-0}";;
 'is-enabled fail2ban') echo "${BOOT:-enabled}"; [ "${BOOT:-enabled}" = enabled ];;
 'status sshd') echo 'Total failed: 42'; echo 'Banned IP list: 192.0.2.5 2001:db8::8'; exit "${JAIL:-0}";;
 'get sshd actions') printf 'The jail sshd has the following actions:\n%s\n' "$ACTIONS";;
 'get sshd action nftables-multiport port') echo 22;;
 'get sshd action nftables-multiport protocol') echo tcp;;
 'get sshd action iptables-multiport port') echo "$PORTS"; exit "${DENIED:-0}";;
 'get sshd action iptables-multiport protocol') echo "$PROTOCOL"; exit "$PROTO_DENIED";;
 *) exit 1;;
esac`), 0700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestMasterFail2banProtection(t *testing.T) {
	a := newAPI(t)
	masterFixture(t)
	for _, tc := range []struct {
		name, saved, ports, boot, service, jail, denied string
		protected                                       bool
	}{
		{"fallback", "32123", "32123,22", "enabled", "0", "0", "0", true},
		{"alias", "22", "ssh", "enabled", "0", "0", "0", true},
		{"stale", "32123", "22,3212", "enabled", "0", "0", "0", false},
		{"disabled", "32123", "32123", "disabled", "0", "0", "0", false},
		{"service", "32123", "32123", "enabled", "3", "0", "0", false},
		{"jail", "32123", "32123", "enabled", "0", "1", "0", false},
		{"unreadable", "32123", "32123", "enabled", "0", "0", "1", false},
		{"unknown", "", "22", "enabled", "0", "0", "0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a.Store.SetSetting("ssh_port", tc.saved)
			for k, v := range map[string]string{"PORTS": tc.ports, "SERVICE": tc.service, "JAIL": tc.jail, "BOOT": tc.boot, "DENIED": tc.denied} {
				t.Setenv(k, v)
			}
			rec := httptest.NewRecorder()
			a.Fail2banStatus(rec, httptest.NewRequest("GET", "/api/fail2ban", nil))
			var out struct{ Master map[string]any }
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			m := out.Master
			if m["protected"] != tc.protected || m["service_active"] != (tc.service == "0") || m["enabled"] != (tc.boot == "enabled") || m["jail_active"] != (tc.jail == "0") || m["detail"] == "" {
				t.Fatal(m)
			}
			if tc.protected && (m["running"] != true || m["total_failed"] != float64(42) || len(m["banned"].([]any)) != 2 || len(m["actions"].([]any)) != 2) {
				t.Fatal(m)
			}
		})
	}
}

func TestMasterFail2banActionProtocol(t *testing.T) {
	masterFixture(t)
	t.Setenv("ACTIONS", "nftables-multiport\niptables-multiport")
	t.Setenv("PORTS", "32123")
	for _, tc := range []struct {
		protocol, denied string
		want             bool
	}{
		{"udp", "0", false}, {"", "0", false}, {"notcp", "0", false},
		{"tcp", "1", false}, {"tcp,unknown", "0", false},
		{"tcp", "0", true}, {"udp, tcp", "0", true}, {"TCP UDP", "0", true},
	} {
		t.Setenv("PROTOCOL", tc.protocol)
		t.Setenv("PROTO_DENIED", tc.denied)
		state := masterProtection(t.Context(), "32123")
		if !state.Running || state.Protected != tc.want || state.PortMatch != tc.want {
			t.Errorf("protocol=%q denied=%s: %+v", tc.protocol, tc.denied, state)
		}
	}
}

func TestMasterFail2banRepairVerifiesAction(t *testing.T) {
	dir := masterFixture(t)
	t.Setenv("PORTS", "22")
	if err := setupMasterFail2ban(dir, "32123", true); err == nil {
		t.Fatal("wrong action accepted")
	}
	t.Setenv("PORTS", "32123")
	t.Setenv("PROTOCOL", "udp")
	if err := setupMasterFail2ban(dir, "32123", true); err == nil {
		t.Fatal("UDP action accepted")
	}
	t.Setenv("PROTOCOL", "tcp")
	if err := setupMasterFail2ban(dir, "32123", true); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BOOT", "disabled")
	if err := setupMasterFail2ban(dir, "32123", true); err == nil {
		t.Fatal("disabled unit accepted")
	}
	trace, err := os.ReadFile(dir + "/log")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"restart", "reload", "unban", "ufw"} {
		if strings.Contains(string(trace), bad) {
			t.Fatal(string(trace))
		}
	}
}

func TestFail2banActionReload(t *testing.T) {
	const connection = "192.0.2.1 5555 192.0.2.2 32123"
	for _, tc := range []struct{ after, protocol string }{
		{"port", "udp"},     // 32123/udp → 22/tcp под тем же именем
		{"protocol", "tcp"}, // 32123/tcp → 32123/tcp,udp: одного признака TCP мало
	} {
		fixture := func(t *testing.T) string {
			d := installedNode(t, legacyNodeJail)
			if err := os.WriteFile(d+"/protocol", []byte(tc.protocol), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(d+"/reload-after-"+tc.after, nil, 0600); err != nil {
				t.Fatal(err)
			}
			return d
		}
		t.Run(tc.after+"/inspect", func(t *testing.T) {
			out, err := runNodeScript(t, fixture(t), NodeSecurityScript(32123), connection)
			var snapshot Fail2banSnapshot
			if err != nil || json.Unmarshal([]byte(out), &snapshot) != nil {
				t.Fatalf("inspect: %v %s", err, out)
			}
			s := snapshot.Check(32123)
			want := Fail2banAction{Name: "iptables-multiport", Port: "32123", TCP: false}
			if s.Protected || s.PortMatch || !s.Running || !s.Enabled || s.Detail == "" || len(s.Actions) != 1 || s.Actions[0] != want {
				t.Fatalf("unstable action: %+v", s)
			}
		})
		t.Run(tc.after+"/setup", func(t *testing.T) {
			d := fixture(t)
			out, err := runNodeScript(t, d, F2bSetupScript(32123), connection)
			if err == nil || !strings.Contains(out, "не подтверждён TCP-порт") || strings.Contains(out, "F2B_OK") {
				t.Fatalf("setup: %v %s", err, out)
			}
			if _, err := os.Lstat(d + "/fail2ban/jail.d/xkit-node-sshd.local"); !os.IsNotExist(err) {
				t.Fatal("unverified drop-in left behind")
			}
		})
	}
}

func TestSetupNodeActionProtocol(t *testing.T) {
	for _, protocol := range []string{"udp", "", "notcp", "tcp,udp"} {
		d := installedNode(t, legacyNodeJail)
		if err := os.WriteFile(d+"/protocol", []byte(protocol), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := runNodeScript(t, d, F2bSetupScript(32022), "192.0.2.1 5555 192.0.2.2 32022")
		want := protocol == "tcp,udp"
		if (err == nil) != want || strings.Contains(out, "F2B_OK") != want {
			t.Errorf("protocol=%q: %v %s", protocol, err, out)
		}
		if _, err := os.Lstat(d + "/fail2ban/jail.d/xkit-node-sshd.local"); !want && !os.IsNotExist(err) {
			t.Errorf("protocol=%q: unverified drop-in left behind", protocol)
		}
	}
}

func TestSetupNodeChecksAutostart(t *testing.T) {
	d := installedNode(t, legacyNodeJail)
	if err := os.WriteFile(d+"/failure", []byte("is-enabled fail2ban"), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := runNodeScript(t, d, F2bSetupScript(32022), "192.0.2.1 5555 192.0.2.2 32022")
	if err == nil || strings.Contains(out, "F2B_OK") {
		t.Fatal("disabled unit accepted")
	}
	log, _ := os.ReadFile(d + "/log")
	if strings.Contains(string(log), "reload") || strings.Contains(string(log), "systemctl enable") {
		t.Fatal("changed owner policy", string(log))
	}
}

func TestMasterFail2banCheckLoadLimit(t *testing.T) {
	dir := masterFixture(t)
	t.Setenv("PORTS", "32123")
	for range cap(securitySlots) {
		securitySlots <- struct{}{}
		defer func() { <-securitySlots }()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	state := masterProtection(ctx, "32123")
	if _, err := os.Stat(dir + "/log"); !os.IsNotExist(err) || state.Protected {
		t.Fatal("overloaded verification started", state)
	}
}
