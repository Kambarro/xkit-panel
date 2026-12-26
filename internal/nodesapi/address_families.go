package nodesapi

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/kambarro/xkit-panel/internal/httpx"
)

// A path belongs to this master and this node. It is not a setting on the node
// and it says nothing about the addresses used by clients or internet exits.
type AddressPath struct {
	Master string `json:"master"`
	Node   string `json:"node"`
	State  string `json:"state"`
}
type NodePaths struct {
	IPv4 AddressPath `json:"ipv4"`
	IPv6 AddressPath `json:"ipv6"`
}

func (p NodePaths) path(family string) AddressPath {
	if family == "ipv6" {
		return p.IPv6
	}
	return p.IPv4
}

// Only the registered SSH host is contacted. The browser never supplies a probe address.
const nodeInventory = `printf '%s\n' "$SSH_CONNECTION"; ip -j addr show up scope global`

func publicV6(ip netip.Addr) bool {
	return ip.Is6() && !ip.Is4In6() && ip.IsGlobalUnicast() && !ip.IsPrivate() && ip.Zone() == ""
}

func nodeIPs(raw string) (v4, v6 netip.Addr, known bool) {
	line, body, ok := strings.Cut(raw, "\n")
	if !ok {
		return
	}
	var list []struct {
		Info []struct {
			Local                                       string `json:"local"`
			Scope                                       string `json:"scope"`
			Tentative, Deprecated, Temporary, DadFailed bool
		} `json:"addr_info"`
	}
	if json.Unmarshal([]byte(body), &list) != nil {
		return
	}
	known = true
	var preferred netip.Addr
	if fields := strings.Fields(line); len(fields) == 4 {
		preferred, _ = netip.ParseAddr(fields[2])
	}
	for _, link := range list {
		for _, entry := range link.Info {
			if entry.Scope != "global" || entry.Tentative || entry.Deprecated || entry.Temporary || entry.DadFailed {
				continue
			}
			ip, err := netip.ParseAddr(entry.Local)
			if err != nil {
				continue
			}
			if publicV6(ip) && (!v6.IsValid() || ip == preferred) {
				v6 = ip
			}
			if ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() && (!v4.IsValid() || ip == preferred) {
				v4 = ip
			}
		}
	}
	return
}

// UDP connect asks the kernel for its source address; it does not send a probe.
func routeSource(dest netip.Addr) (netip.Addr, error) {
	c, e := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dest, 443)))
	if e != nil {
		return netip.Addr{}, e
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}

func makePath(node netip.Addr, known, hasLocal bool, source func(netip.Addr) (netip.Addr, error)) AddressPath {
	p := AddressPath{State: "unknown"}
	if node.IsValid() {
		p.Node = node.String()
	}
	switch {
	case !hasLocal:
		p.State = "master_missing"
	case !known:
	case !node.IsValid():
		p.State = "node_missing"
	default:
		local, err := source(node)
		p.State = "unavailable"
		if err == nil && local.IsValid() && node.Is4() == local.Is4() && (!node.Is6() || publicV6(local)) {
			p.Master = local.String()
			p.State = "ready"
		}
	}
	return p
}

func (a *API) discoverPaths(ctx context.Context, host string) NodePaths {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	raw, err := a.nodeSSHCommand(ctx, host, nodeInventory).Output()
	v4, v6, known := nodeIPs(string(raw))
	return inventoryPaths(ctx, host, v4, v6, known && err == nil)
}

func inventoryPaths(ctx context.Context, host string, v4, v6 netip.Addr, known bool) NodePaths {
	// Preserve the registered IPv4 destination when a node is behind NAT.
	if ip, e := netip.ParseAddr(host); e == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			v4 = ip
		}
	} else if ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip4", host); e == nil && len(ips) > 0 {
		v4 = ips[0].Unmap()
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return NodePaths{IPv4: AddressPath{State: "unknown"}, IPv6: AddressPath{State: "unknown"}}
	}
	var has4, has6 bool
	for _, v := range local {
		if ip, ok := v.(*net.IPNet); ok {
			addr, _ := netip.AddrFromSlice(ip.IP)
			addr = addr.Unmap()
			has4 = has4 || addr.Is4() && addr.IsGlobalUnicast()
			has6 = has6 || publicV6(addr)
		}
	}
	return NodePaths{IPv4: makePath(v4, known || v4.IsValid(), has4, routeSource), IPv6: makePath(v6, known, has6, routeSource)}
}

// A previous measurement must not follow changed addresses or survive indefinitely.
func (paths *NodePaths) recent(rep SurveyReport, now time.Time) {
	if !rep.Done || !rep.Isolated || rep.Error != "" || rep.FinishedAt > now.Unix() || rep.FinishedAt < now.Add(-15*time.Minute).Unix() {
		return
	}
	for _, r := range rep.Results {
		if !r.OK || r.Skipped {
			continue
		}
		p := &paths.IPv4
		if r.Family == "ipv6" {
			p = &paths.IPv6
		} else if r.Family != "ipv4" {
			continue
		}
		if p.State == "ready" && *p == rep.Paths.path(r.Family) {
			p.State = "verified"
		}
	}
}

func (a *API) AddressFamilies(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		http.Error(w, "Нужна нода", 400)
		return
	}
	var host string
	if err := a.Store.DB().QueryRowContext(r.Context(), `SELECT host FROM nodes WHERE id=?`, id).Scan(&host); err != nil {
		http.Error(w, "Нода не найдена", 404)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.WriteJSON(w, a.CurrentPaths(r.Context(), id, host))
}

func (a *API) CurrentPaths(ctx context.Context, id, host string) NodePaths {
	paths := a.discoverPaths(ctx, host)
	var rep SurveyReport
	if raw := a.Store.GetSetting("survey_"+id, ""); raw != "" && json.Unmarshal([]byte(raw), &rep) == nil && rep.NodeID == id {
		paths.recent(rep, time.Now())
	}
	return paths
}

// Doctor never generates benchmark traffic and does not expose IPs in its report.
func (p NodePaths) DoctorSummary() (string, string) {
	labels := map[string]string{"ready": "есть маршрут, без замера", "master_missing": "нет на мастере", "node_missing": "нет на ноде", "unknown": "не определено", "unavailable": "нет маршрута", "verified": "подтверждено замером"}
	status := "ok"
	if len(selectedFamilies("both", p)) == 0 {
		status = "warn"
	}
	return status, "IPv4: " + labels[p.IPv4.State] + "; IPv6: " + labels[p.IPv6.State]
}
