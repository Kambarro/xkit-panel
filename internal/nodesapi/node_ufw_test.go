package nodesapi

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/securityapi"
	"github.com/kambarro/xkit-panel/internal/store"
)

const ufw4 = `Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
80/tcp ALLOW IN Anywhere
443/tcp ALLOW IN Anywhere
32123/tcp ALLOW IN 192.0.2.1
443/udp ALLOW IN Anywhere # XKIT:node-tunnel
10.1.1.1 443/udp ALLOW IN 192.0.2.1
`
const ufw6 = `80/tcp (v6) ALLOW IN Anywhere (v6)
443/tcp (v6) ALLOW IN Anywhere (v6)
2001:db8::2 443/udp ALLOW IN 2001:db8::1
443/udp (v6) ALLOW IN Anywhere (v6) # XKIT:node-tunnel
`

func TestNodeUFWEligibility(t *testing.T) {
	const raw = `192.0.2.1 5555 10.1.1.1 32123
[{"addr_info":[{"local":"2001:db8::2","scope":"global"}]}]`
	peer, dst := installationPeers(raw)
	source := func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("2001:db8::1"), nil }
	n := store.Node{ID: "a", Host: "site.example.org", SSHPort: 32123, Port: 443, Tunnel: "hysteria2"}
	for _, tc := range []struct {
		name, old, next string
		want            bool
	}{
		{"dual", "", "", true},
		{"public deny collision", "80/tcp (v6)", "443/udp DENY IN Anywhere\n80/tcp (v6)", false},
		{"masked unsigned", "80/tcp (v6)", "443/udp REJECT IN Anywhere\n443/udp ALLOW IN Anywhere\n80/tcp (v6)", false},
		{"extra v6 field", "2001:db8::1", "2001:db8::1 (v6) (v6)", false},
		{"single owned family", "443/udp (v6) ALLOW IN Anywhere (v6) # XKIT:node-tunnel", "", true},
		{"unsigned", "# XKIT:node-tunnel", "", false},
		{"extra comment", "# XKIT:node-tunnel", "# XKIT:node-tunnel edited", false},
		{"duplicate", "# XKIT:node-tunnel", "# XKIT:node-tunnel\n443/udp ALLOW IN Anywhere # XKIT:node-tunnel", false},
		{"not exact", "10.1.1.1 443/udp", "10.1.1.1 440:450/udp", false},
		{"missing v6", "2001:db8::1", "2001:db8::5", false},
		{"other v6 destination", "2001:db8::2 443/udp", "2001:db8::3 440:450/udp ALLOW IN 2001:db8::4\n2001:db8::2 443/udp", false},
		{"scoped v6 denied", "2001:db8::2 443/udp", "443/udp (v6) DENY IN Anywhere (v6)\n2001:db8::2 443/udp", false},
		{"scoped v4 denied", "10.1.1.1 443/udp", "443/udp DENY IN Anywhere\n10.1.1.1 443/udp", false},
		{"user access", "10.1.1.1 443/udp", "443/udp ALLOW IN 192.0.2.7\n10.1.1.1 443/udp", false},
		{"broken web", "80/tcp (v6)", "81/tcp (v6)", false},
		{"broken ssh", "32123/tcp", "22345/tcp", false},
		{"unsupported policy", "deny (incoming)", "allow (incoming)", false},
		{"malformed", "80/tcp ALLOW", "unknown\n80/tcp ALLOW", false},
		{"partial marker", "Anywhere (v6) # XKIT:node-tunnel", "Anywhere # XKIT:node-tunnel", false},
		{"other protocol", "443/udp ALLOW IN Anywhere", "443 ALLOW IN Anywhere", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := strings.Replace(ufw4+ufw6, tc.old, tc.next, 1)
			got := nodeFirewall(status, n, raw, peer, dst, source)
			if got.Repairable != tc.want || got.Repairable && got.OK {
				t.Fatal(got)
			}
		})
	}
	for _, change := range []func(*store.Node){func(n *store.Node) { n.Tunnel = "awg" }, func(n *store.Node) { n.Port = 8443 }, func(n *store.Node) { n.Host = "192.0.2.3" }} {
		other := n
		change(&other)
		if nodeFirewall(ufw4+ufw6, other, raw, peer, dst, source).Repairable {
			t.Fatal(other)
		}
	}
}

const opsIPs = `[{"addr_info":[{"family":"inet","local":"192.0.2.10","scope":"global"}]}]`
const opsConnection = "192.0.2.1 5555 192.0.2.10 32123"
const public4 = "443/udp ALLOW IN Anywhere # XKIT:node-tunnel\n"
const public6 = "443/udp (v6) ALLOW IN Anywhere (v6) # XKIT:node-tunnel\n"
const opsV6 = `80/tcp (v6) ALLOW IN Anywhere (v6) # XKIT:node-http
443/tcp (v6) ALLOW IN Anywhere (v6) # XKIT:node-https
32123/tcp (v6) ALLOW IN Anywhere (v6) # XKIT:node-ssh
` + public6

func opsRules() string {
	return strings.Replace(ufw4, "10.1.1.1 443/udp", "443/udp", 1) + opsV6
}

func TestNodeUFWUnfilteredInventory(t *testing.T) {
	// iproute2 6.19 оставляет пустые объекты в addr_info при фильтре scope global.
	for _, script := range []string{securityapi.NodeSecurityScript(32123), nodeUFWProgram} {
		if !strings.Contains(script, "'ip', '-j', 'addr', 'show', 'up'") || strings.Contains(script, "'up', 'scope', 'global'") {
			t.Error("expected full inventory on all active interfaces")
		}
	}
	_, dst := installationPeers(opsConnection)
	for _, tc := range []struct {
		addr string
		ok   bool
	}{
		{`{"family":"inet","local":"127.0.0.1","scope":"host"},{"family":"inet6","local":"::1","scope":"host"},{"family":"inet6","local":"fe80::a","scope":"link"}`, true},
		{`{"family":"inet","local":"169.254.1.1","scope":"link"}`, true},
		{`{}`, false}, {`{"family":"inet6","local":"2001:db8::1","scope":"link"}`, false},
		{`{"family":"inet","local":"::1","scope":"host"}`, false}, {`{"family":"inet6","local":"fd00::1","scope":"host"}`, false},
	} {
		ips := strings.Replace(opsIPs, `[{`, `[{"addr_info":[`+tc.addr+`]},{`, 1)
		known, only4 := ufwInventory(opsConnection+"\n"+ips, dst)
		if known != tc.ok || only4 != tc.ok {
			t.Errorf("%s: %v %v", tc.addr, known, only4)
		}
	}
}

func TestNodeUFWIPv4Pair(t *testing.T) {
	n := store.Node{ID: "a", Host: "site.example.org", SSHPort: 32123, Port: 443, Tunnel: "hysteria2"}
	peer, dst := installationPeers(opsConnection)
	check := func(rules, ips string) (bool, bool) {
		got := nodeFirewall(rules, n, opsConnection+"\n"+ips, peer, dst, func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("2001:db8::1"), nil })
		if (got.OK || got.Repairable) != (got.RepairBlock == "") {
			t.Errorf("invalid block: %+v", got)
		}
		return got.OK, got.Repairable
	}
	before := opsRules()
	if ok, repair := check(before, opsIPs); ok || !repair {
		t.Fatalf("Ops: ok=%v repair=%v", ok, repair)
	}
	after := strings.Replace(strings.Replace(before, public4, "", 1), public6, "", 1)
	if ok, repair := check(after, opsIPs); !ok || repair {
		t.Fatalf("clean: ok=%v repair=%v", ok, repair)
	}
	dual := strings.Replace(opsIPs, "}]", `},{"family":"inet6","local":"2001:db8::2","scope":"global"}]`, 1)
	if ok, repair := check(after, dual); ok || repair {
		t.Fatal("new IPv6 without scoped ALLOW")
	}
	if ok, repair := check(after+"440:450/udp ALLOW IN 2001:db8::1\n", dual); ok || repair {
		t.Error("new IPv6 with non-exact ALLOW")
	}

	for _, acl := range []string{
		public6,
		"garbage\n" + public6,
		"443/udp (v6) ALLOW IN",
		"192.0.2.11 443/udp ALLOW IN 192.0.2.7",
		"443/udp 80/tcp (v6) ALLOW IN Anywhere (v6)",
		public6 + public6,
		"443/udp (v6) ALLOW IN Anywhere (v6) # user",
		"443/udp ALLOW IN 2001:db8::1",
		"2001:db8::2 443/udp ALLOW IN 2001:db8::1",
		"2001:db8::/32 ALLOW IN Anywhere (v6)",
		"443 (v6) LIMIT IN Anywhere (v6)",
		"80,440:450/udp (v6) ALLOW IN Anywhere (v6)",
		"Anywhere on eth0 (v6) ALLOW IN Anywhere (v6)",
		"Custom (v6) ALLOW IN Anywhere (v6)",
	} {
		for _, rules := range []string{before, after} {
			if ok, repair := check(rules+acl+"\n", opsIPs); ok || repair {
				t.Errorf("ignored %q, ok=%v repair=%v", acl, ok, repair)
			}
		}
	}
	for _, ips := range []string{
		"[]", "null", "[{}]", "garbage",
		`[{"addr_info":[{"family":"inet6","local":"fd00::1","scope":"global"}],"addr_info":[{"family":"inet","local":"192.0.2.10","scope":"global"}]}]`,
		strings.Replace(opsIPs, `"inet"`, `null`, 1),
		strings.Replace(opsIPs, `"scope"`, `"flags":["tentative"],"scope"`, 1),
		strings.Replace(opsIPs, ".10", ".11", 1),
		strings.Replace(opsIPs, "inet", "inet6", 1),
	} {
		if ok, repair := check(before, ips); ok || repair {
			t.Errorf("unproven: %s", ips)
		}
	}
	for _, addr := range []string{
		`{}`,
		`null`,
		`{"local":"broken","scope":"global"}`,
		`{"local":"fd00::1","scope":"global"}`,
		`{"local":"2001:db8::2","scope":"global","temporary":true}`,
		`{"local":"2001:db8::2","scope":"global","tentative":true}`,
		`{"local":"2001:db8::2","scope":"global","dadfailed":true}`,
		`{"local":"2001:db8::2","scope":"global","deprecated":true}`,
	} {
		if ok, repair := check(before, strings.Replace(opsIPs, "}]", "},"+addr+"]", 1)); ok || repair {
			t.Errorf("ignored %s", addr)
		}
	}
}

func TestNodeUFWRealityMissingAllow(t *testing.T) {
	n := store.Node{Host: "site.example.org", SSHPort: 32123, Port: 8443, Tunnel: "reality"}
	peer, dst := installationPeers(opsConnection)
	got := nodeFirewall(opsRules(), n, opsConnection+"\n"+opsIPs, peer, dst, nil)
	if got.OK || got.Repairable || got.RepairBlock != "ufw_unsupported" {
		t.Fatalf("expected ufw_unsupported, got %+v", got)
	}
}

func TestNodeUFWRepairBlock(t *testing.T) {
	n := store.Node{Host: "site.example.org", SSHPort: 32123, Port: 443, Tunnel: "hy2"}
	peer, dst := installationPeers(opsConnection)
	for _, tc := range []struct{ block, old, next string }{
		{"ufw_policy", "deny (incoming)", "allow (incoming)"},
		{"ufw_unavailable", "Status: active", "Status: inactive"},
		{"ufw_rules", "# XKIT:node-tunnel", "# user"},
		{"ufw_scope", "443/udp ALLOW IN 192.0.2.1", "443/udp ALLOW IN 192.0.2.0/24"},
		{"ufw_web", "80/tcp", "81/tcp"},
		{"ufw_ssh", "32123/tcp", "22/tcp"},
		{"ufw_tunnel", public4, "443/udp DENY IN 192.0.2.1\n"},
		{"ufw_ipv6", public6, public6 + "443/udp ALLOW IN 2001:db8::1\n"},
		{"ufw_inventory", "", ""}, {"ufw_route", "", ""}, {"ufw_unsupported", "", ""},
	} {
		t.Run(tc.block, func(t *testing.T) {
			node := n
			ips := opsIPs
			switch tc.block {
			case "ufw_inventory":
				ips = `null`
			case "ufw_route":
				ips = strings.Replace(opsIPs, "}]", `},{"family":"inet6","local":"2001:db8::2","scope":"global"}]`, 1)
			case "ufw_unsupported":
				node.Host = "192.0.2.10"
			}
			rules := opsRules()
			if tc.block == "ufw_tunnel" {
				rules = strings.Replace(rules, public6, "", 1)
			}
			got := nodeFirewall(strings.Replace(rules, tc.old, tc.next, 1), node, opsConnection+"\n"+ips, peer, dst, func(netip.Addr) (netip.Addr, error) { return netip.Addr{}, nil })
			if got.OK || got.Repairable || got.RepairBlock != tc.block {
				t.Fatal(got)
			}
		})
	}
}
