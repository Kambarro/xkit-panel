package nodesapi

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestSecurityCheckRules(t *testing.T) {
	n := store.Node{SSHPort: 32123, Port: 443, Tunnel: "hysteria2"}
	raw := `192.0.2.1 5555 10.1.1.1 32123
[{"addr_info":[{"local":"2001:db8::2","scope":"global"}]}]`
	peer, dst := installationPeers(raw)
	source := func(ip netip.Addr) (netip.Addr, error) {
		if ip.String() != "2001:db8::2" {
			t.Fatal(ip)
		}
		return netip.MustParseAddr("2001:db8::1"), nil
	}
	const base = `Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
80/tcp ALLOW IN Anywhere
443/tcp ALLOW IN Anywhere
80/tcp (v6) ALLOW IN Anywhere (v6)
443/tcp (v6) ALLOW IN Anywhere (v6)
32123/tcp ALLOW IN 192.0.2.1
10.1.1.1 443/udp ALLOW IN 192.0.2.1
2001:db8::2 443/udp ALLOW IN 2001:db8::1
`
	t.Run("shared HTTPS vs dedicated TCP", func(t *testing.T) {
		tcp := n
		tcp.Tunnel = "reality"
		if got := nodeFirewall(base, tcp, raw, peer, dst, source); !got.OK {
			t.Fatal(got)
		}
		tcp.Port = 9145
		rules := strings.ReplaceAll(base, "443/udp", "9145/tcp")
		if got := nodeFirewall(rules, tcp, raw, peer, dst, source); !got.OK {
			t.Fatal(got)
		}
		if got := nodeFirewall(rules+"9145/tcp ALLOW IN Anywhere\n", tcp, raw, peer, dst, source); got.OK {
			t.Fatal(got)
		}
	})
	for _, tc := range []struct {
		name, old, new, detail string
		ok                     bool
	}{
		{"dual", "", "", "IPv6 транспорт 443/udp: ALLOW", true},
		{"deny later", "", "", "IPv4 SSH 32123/tcp: ALLOW", true},
		{"wrong dst", "10.1.1.1 443/udp", "10.1.1.2 443/udp", "IPv4 транспорт 443/udp: нет", false},
		{"wrong src", "2001:db8::1", "2001:db8::9", "IPv6 транспорт 443/udp: нет", false},
		{"wrong proto", "443/udp", "443/tcp", "IPv4 транспорт 443/udp: нет", false},
		{"wrong port", "80/tcp", "8080/tcp", "IPv4 HTTP 80/tcp: нет", false},
		{"only v4", "80/tcp (v6)", "80/udp (v6)", "IPv6 HTTP 80/tcp: нет", false},
		{"scoped web", "443/tcp ALLOW IN Anywhere", "443/tcp ALLOW IN 192.0.2.1", "IPv4 HTTPS 443/tcp: нет", false},
		{"v6 conflict", "80/tcp (v6)", "80/tcp (v6) DENY IN Anywhere (v6)\n80/tcp (v6)", "DENY", false},
		{"blocked range", "32123/tcp", "32000:33000/tcp REJECT IN 192.0.2.0/24\n32123/tcp", "REJECT", false},
		{"any denied", "32123/tcp", "10.1.1.1 DENY IN 192.0.2.1\n32123/tcp", "DENY", false},
		{"cidr", "32123/tcp ALLOW IN 192.0.2.1", "32123/tcp ALLOW IN 192.0.2.0/24", "IPv4 SSH 32123/tcp: ALLOW", true},
		{"other dest", "80/tcp", "10.1.1.2 80/tcp DENY IN Anywhere\n80/tcp", "IPv4 HTTP 80/tcp: ALLOW", true},
		{"ignore out", "80/tcp", "80/tcp DENY OUT Anywhere\n80/tcp", "IPv4 HTTP 80/tcp: ALLOW", true},
		{"inactive", "Status: active", "Status: inactive", "выключен", false},
		{"policy", "deny (incoming)", "allow (incoming)", "политика", false},
		{"policy comment", "Default: deny (incoming)", "# Default: deny (incoming)", "политика", false},
		{"interface restriction", "32123/tcp", "Anywhere on eth0 DENY IN 192.0.2.1\n32123/tcp", "не подтверждено", false},
		{"unknown profile", "443/tcp", "Nginx Full DENY IN Anywhere\n443/tcp", "не подтверждено", false},
		{"narrow destination", "80/tcp", "10.1.1.1 80/tcp", "IPv4 HTTP 80/tcp: ALLOW", true},
		{"public tunnel", "10.1.1.1 443/udp ALLOW IN 192.0.2.1", "443/udp ALLOW IN Anywhere", "транспорт 443/udp: ALLOW (общий)", false},
		{"subnet", "443/udp ALLOW IN 192.0.2.1", "443/udp ALLOW IN 192.0.2.0/24", "IPv4 транспорт 443/udp: ALLOW (общий)", false},
		{"v6 subnet", "2001:db8::1", "2001:db8::/64", "IPv6 транспорт 443/udp: ALLOW (общий)", false},
		{"host prefix", "443/udp ALLOW IN 192.0.2.1", "443/udp ALLOW IN 192.0.2.1/32", "IPv4 транспорт 443/udp: ALLOW", true},
		{"v6 host prefix", "2001:db8::1", "2001:db8::1/128", "IPv6 транспорт 443/udp: ALLOW", true},
		{"public after exact", "443/udp ALLOW IN 192.0.2.1", "443/udp ALLOW IN 192.0.2.1\n443/udp ALLOW IN Anywhere", "IPv4 транспорт 443/udp: ALLOW (общий)", false},
		{"public v6 after exact", "2001:db8::1", "2001:db8::1\n440:450/udp (v6) ALLOW IN Anywhere (v6)", "IPv6 транспорт 443/udp: ALLOW (общий)", false},
		{"public before exact", "10.1.1.1 443/udp", "443/udp ALLOW IN Anywhere\n10.1.1.1 443/udp", "IPv4 транспорт 443/udp: ALLOW (общий)", false},
		{"blocked first", "10.1.1.1 443/udp", "443/udp DENY IN Anywhere\n10.1.1.1 443/udp", "IPv4 транспорт 443/udp: DENY", false},
		{"shadowed public", "443/udp ALLOW IN 192.0.2.1", "443/udp ALLOW IN 192.0.2.1\n443/udp REJECT IN Anywhere\n443/udp ALLOW IN Anywhere", "IPv4 транспорт 443/udp: ALLOW", true},
		{"partial deny", "443/udp ALLOW IN 192.0.2.1", "443/udp ALLOW IN 192.0.2.1\n443/udp DENY IN 192.0.2.0/24\n443/udp ALLOW IN Anywhere", "IPv4 транспорт 443/udp: ALLOW (общий)", false},
		{"other destination", "2001:db8::1", "2001:db8::1\n10.1.1.2 443/udp ALLOW IN Anywhere", "IPv4 транспорт 443/udp: ALLOW", true},
		{"other host", "2001:db8::1", "2001:db8::1\n443/udp ALLOW IN 192.0.2.9", "IPv4 транспорт 443/udp: ALLOW (общий)", false},
		{"all ports", "2001:db8::1", "2001:db8::1\nAnywhere ALLOW IN Anywhere", "IPv4 транспорт 443/udp: ALLOW (общий)", false},
		{"no dedicated port", "10.1.1.1 443/udp", "Anywhere", "IPv4 транспорт 443/udp: нет", false},
		{"limit is not deny", "2001:db8::1", "2001:db8::1\n443/udp LIMIT IN Anywhere", "IPv4 транспорт 443/udp: ALLOW (общий)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := strings.Replace(base, tc.old, tc.new, 1)
			if tc.name == "deny later" {
				status += "32123/tcp DENY IN Anywhere\n"
			}
			got := nodeFirewall(status, n, raw, peer, dst, source)
			if got.OK != tc.ok || !strings.Contains(got.Detail, tc.detail) {
				t.Fatal(got)
			}
		})
	}
}
