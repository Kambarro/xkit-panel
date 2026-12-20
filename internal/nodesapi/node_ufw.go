package nodesapi

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"github.com/kambarro/xkit-panel/internal/store"
)

func ufwTarget(n store.Node) bool {
	return camoDomainOK(n.Host) && n.SSHPort > 0 && n.SSHPort <= 65535 && n.SSHPort != 80 && n.SSHPort != 443 && n.Port == 443 && (n.Tunnel == "hysteria2" || n.Tunnel == "hy2")
}

var ufwPolicy = regexp.MustCompile(`^Default: (deny|reject) \(incoming\), allow \(outgoing\)(, (disabled|deny|reject|allow) \(routed\))?$`)

// Only the two literal public forms created by the old provisioner. Never
// interpret a port range, interface, profile or partial comment as ownership.
func ufwCandidate(lines []string, v4, v6 netip.Addr) []string {
	var after []string
	var policy, drop4, drop6 bool
	for _, line := range lines {
		text, comment, _ := strings.Cut(line, "#")
		body := strings.Join(strings.Fields(text), " ")
		switch {
		case line == "", body == "To Action From", body == "-- ------ ----", strings.HasPrefix(line, "Logging:"), strings.HasPrefix(line, "New profiles:"):
		case ufwPolicy.MatchString(line) && !policy:
			policy = true
		case body == "443/udp ALLOW IN Anywhere" && strings.TrimSpace(comment) == "XKIT:node-tunnel":
			if drop4 || !v4.IsValid() {
				return nil
			}
			drop4 = true
			continue
		case body == "443/udp (v6) ALLOW IN Anywhere (v6)" && strings.TrimSpace(comment) == "XKIT:node-tunnel":
			if drop6 || !v6.IsValid() {
				return nil
			}
			drop6 = true
			continue
		default:
			fields := strings.Fields(text)
			if len(fields) < 4 || !slices.Contains(fields, "IN") && !slices.Contains(fields, "OUT") && !slices.Contains(fields, "FWD") {
				return nil
			}
			// A second public tuple (including DENY) could be replaced by an undo.
			if fields[0] == "443/udp" && slices.Contains(fields, "IN") && slices.Contains(fields, "Anywhere") {
				return nil
			}
			if strings.Contains(comment, "XKIT:node-tunnel") && strings.Contains(body, "443/udp") {
				return nil
			}
		}
		after = append(after, line)
	}
	if !policy || !drop4 && !drop6 {
		return nil
	}
	return after
}

func exactUFWAllow(lines []string, dst netip.Addr, peer string) bool {
	src, err := netip.ParseAddr(peer)
	if err != nil || src.Is4() != dst.Is4() {
		return false
	}
	for _, line := range lines {
		text, _, _ := strings.Cut(line, "#")
		f := strings.Fields(text)
		if len(f) == 5 && f[1] == "(v6)" && dst.Is6() {
			f = slices.Delete(f, 1, 2)
		}
		if len(f) == 5 && f[0] == dst.String() {
			f = f[1:]
		}
		if len(f) == 4 && f[0] == "443/udp" && f[1] == "ALLOW" && f[2] == "IN" && rulePrefix(f[3], dst) == netip.PrefixFrom(src, src.BitLen()) {
			return true
		}
	}
	return false
}
