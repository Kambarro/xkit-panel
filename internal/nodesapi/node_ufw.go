package nodesapi

import (
	"encoding/json/v2"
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

// nodeIPs selects usable routes; a skipped address is not proof of absence.
func ufwInventory(raw string, dst netip.Addr) (known, only4 bool) {
	_, body, ok := strings.Cut(raw, "\n")
	var links []struct {
		Info []struct {
			Family, Local, Scope                        string
			Flags                                       []string
			Tentative, Deprecated, Temporary, DadFailed bool
		} `json:"addr_info"`
	}
	if !ok || json.Unmarshal([]byte(body), &links, json.MatchCaseInsensitiveNames(true)) != nil || links == nil {
		return false, false
	}
	var v4, v6 netip.Addr
	var explicit4 bool
	for _, link := range links {
		if link.Info == nil {
			return false, false
		}
		for _, a := range link.Info {
			ip, err := netip.ParseAddr(a.Local)
			if err != nil || ip.Is4In6() || ip.Zone() != "" {
				return false, false
			}
			// With unfiltered iproute2 JSON, skip only proven local addresses.
			// Empty objects and global IPs labelled as local are not evidence.
			family := "inet"
			if ip.Is6() {
				family = "inet6"
			}
			if a.Family == family && (a.Scope == "host" && ip.IsLoopback() || a.Scope == "link" && ip.IsLinkLocalUnicast()) {
				continue
			}
			if !ip.IsGlobalUnicast() || a.Scope != "global" || len(a.Flags) > 0 || a.Tentative || a.Deprecated || a.Temporary || a.DadFailed {
				return false, false
			}
			if ip.Is4() {
				if v4.IsValid() || a.Family != "" && a.Family != "inet" {
					return false, false
				}
				v4 = ip
				explicit4 = a.Family == "inet"
			} else {
				if v6.IsValid() || !publicV6(ip) || a.Family != "" && a.Family != "inet6" {
					return false, false
				}
				v6 = ip
			}
		}
	}
	return true, explicit4 && dst.Is4() && v4 == dst && !dst.IsPrivate() && !v6.IsValid()
}

func ufwIPv6(fields []string) bool {
	for _, f := range fields {
		ip, _, _ := strings.Cut(f, "/")
		addr, _ := netip.ParseAddr(ip)
		if f == "(v6)" || addr.Is6() {
			return true
		}
	}
	return false
}

// A destination-specific rule can become effective on the next IP assignment.
// Check all inbound grants, not just rules matching today's SSH destination.
func ufwGrantSafe(fields []string, dst netip.Addr) bool {
	f := slices.DeleteFunc(fields, func(s string) bool { return s == "(v6)" })
	if len(f) < 4 || len(f) > 5 {
		return false
	}
	i := len(f) - 2
	if f[i] == "OUT" || f[i] == "FWD" {
		return true
	}
	if f[i] != "IN" {
		return false
	}
	switch f[i-1] {
	case "DENY", "REJECT":
		return true
	case "ALLOW", "LIMIT":
	default:
		return false
	}
	if len(f) == 5 && !rulePrefix(f[0], dst).IsValid() {
		return false
	}
	match, known := portCovered(f[i-2], 443, "udp")
	if !known || !match {
		return known
	}
	// nodeRule and exactUFWAllow still have to prove exclusive master access.
	return dst.IsValid() && (len(f) == 4 || f[0] == dst.String())
}

const legacy4 = "443/udp ALLOW IN Anywhere"
const legacy6 = "443/udp (v6) ALLOW IN Anywhere (v6)"

// Only the two literal public forms created by the old provisioner. Never
// interpret a port range, interface, profile or partial comment as ownership.
func ufwCandidate(lines []string, v4, v6 netip.Addr, only4 bool) ([]string, string) {
	var after []string
	var policy, drop4, drop6 bool
	for _, line := range lines {
		text, comment, _ := strings.Cut(line, "#")
		body := strings.Join(strings.Fields(text), " ")
		switch {
		case line == "", body == "To Action From", body == "-- ------ ----", strings.HasPrefix(line, "Logging:"), strings.HasPrefix(line, "New profiles:"):
		case strings.HasPrefix(line, "Default:"):
			if policy || !ufwPolicy.MatchString(line) {
				return nil, "ufw_policy"
			}
			policy = true
		case body == legacy4 && strings.TrimSpace(comment) == "XKIT:node-tunnel":
			if drop4 || drop6 || !v4.IsValid() {
				return nil, "ufw_rules"
			}
			drop4 = true
			continue
		case body == legacy6 && strings.TrimSpace(comment) == "XKIT:node-tunnel":
			if drop6 {
				return nil, "ufw_ipv6"
			}
			drop6 = true
			continue
		default:
			fields := strings.Fields(text)
			if len(fields) < 4 || !slices.Contains(fields, "IN") && !slices.Contains(fields, "OUT") && !slices.Contains(fields, "FWD") {
				return nil, "ufw_rules"
			}
			// A second public tuple (including DENY) could be replaced by an undo.
			if fields[0] == "443/udp" && slices.Contains(fields, "IN") && slices.Contains(fields, "Anywhere") {
				if ufwIPv6(fields) && !v6.IsValid() {
					return nil, "ufw_ipv6"
				}
				return nil, "ufw_rules"
			}
			dst, reason := v4, "ufw_scope"
			if ufwIPv6(fields) {
				dst, reason = v6, "ufw_ipv6"
			}
			if !ufwGrantSafe(fields, dst) {
				return nil, reason
			}
			if strings.Contains(comment, "XKIT:node-tunnel") && strings.Contains(body, "443/udp") {
				return nil, "ufw_rules"
			}
		}
		after = append(after, line)
	}
	if !v6.IsValid() && drop6 {
		if !drop4 {
			return nil, "ufw_ipv6"
		}
		if !only4 {
			return nil, "ufw_inventory"
		}
	}
	if !policy {
		return nil, "ufw_policy"
	}
	if !drop4 && !drop6 {
		return nil, ""
	}
	return after, ""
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
