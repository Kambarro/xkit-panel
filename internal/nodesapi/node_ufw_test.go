package nodesapi

import (
	"net/netip"
	"strings"
	"testing"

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
