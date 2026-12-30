package balancer

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/kambarro/xkit-panel/internal/xray"
	"github.com/xtls/xray-core/app/router"
	cmd "github.com/xtls/xray-core/app/router/command"
	xnet "github.com/xtls/xray-core/common/net"
	"net/netip"
	"net/url"
	"os"
	"strings"
)

type TraceStep struct {
	Position int    `json:"position"`
	Source   string `json:"source"`
	Field    string `json:"field"`
	Matched  bool   `json:"matched"`
}
type MasterTrace struct {
	DNSHosts []string    `json:"dns_hosts,omitempty"`
	Live     string      `json:"live"`
	Saved    string      `json:"saved"`
	Steps    []TraceStep `json:"steps"`
	Checked  int         `json:"checked"`
	Snapshot bool        `json:"snapshot"`
}

func traceSource(r *router.RoutingRule) string {
	tag := r.GetRuleTag()
	if strings.HasPrefix(strings.TrimPrefix(tag, xray.ManagedAWGRulePrefix), "budget-deny-") {
		return "budget"
	}
	switch policyRank(tag) {
	case -1:
		return "owner-block"
	case 0:
		return "owner-direct"
	case 1:
		return "owner-proxy"
	case 2:
		return "ads"
	case 3:
		return "ru"
	}
	switch {
	case strings.HasPrefix(tag, "afpd:"):
		return "af-domain"
	case strings.HasPrefix(tag, "afpi:"):
		return "af-ip"
	case strings.HasPrefix(tag, "c:"):
		return "assignment"
	case tag == "af-private":
		return "private"
	}
	return "config"
}

// ConfiguredDNSHosts only exposes configured host names. An endpoint can contain a password,
// a private DoH path or a token. TestRoute does not identify a DNS responder.
func ConfiguredDNSHosts(data []byte) []string {
	var cfg struct {
		DNS struct{ Servers []json.RawMessage }
	}
	if json.Unmarshal(data, &cfg) != nil {
		return nil
	}
	var hosts []string
	for _, b := range cfg.DNS.Servers {
		var addr string
		if json.Unmarshal(b, &addr) != nil {
			var item struct{ Address string }
			if json.Unmarshal(b, &item) != nil {
				continue
			}
			addr = item.Address
		}
		if ip, e := netip.ParseAddr(addr); e == nil {
			hosts = append(hosts, ip.String())
			continue
		}
		if !strings.Contains(addr, "://") {
			addr = "//" + addr
		}
		u, e := url.Parse(addr)
		if e == nil && u.Hostname() != "" {
			hosts = append(hosts, u.Hostname())
		}
	}
	return hosts
}

// TestRoute exposes the outbound, not the matching rule. Explain the persisted
// rules separately through Xray conditions, without inventing a DNS answer.
func (c *Controller) TraceMaster(ctx context.Context, email, target string) (MasterTrace, error) {
	return c.TracePacket(ctx, email, target, "tcp", 443)
}
func (c *Controller) TracePacket(ctx context.Context, email, target, network string, port uint16) (MasterTrace, error) {
	var out MasterTrace
	if c.xray == nil {
		return out, errors.New("no Xray")
	}
	if port == 0 || network != "tcp" && network != "udp" {
		return out, errors.New("invalid transport")
	}
	rc := &cmd.RoutingContext{User: email, InboundTag: c.InboundTag, Network: xnet.Network_TCP, TargetPort: uint32(port)}
	if network == "udp" {
		rc.Network = xnet.Network_UDP
	}
	if ip, err := netip.ParseAddr(target); err == nil {
		rc.TargetIPs = [][]byte{ip.AsSlice()}
	} else {
		rc.TargetDomain = target
	}
	live, err := c.xray.TraceOutbound(ctx, rc)
	if err != nil || live == "" {
		return out, errors.New("no live result")
	}
	out.Live = live
	data, err := os.ReadFile(masterConfigPath)
	if err != nil {
		return out, nil
	}
	if rc.TargetDomain != "" {
		out.DNSHosts = ConfiguredDNSHosts(data)
	}
	snap, err := parseRoutingSnapshot(data)
	if err != nil {
		return out, nil
	}
	request := cmd.AsRoutingContext(rc)
	for i, r := range snap.Rule {
		if err := ctx.Err(); err != nil {
			return MasterTrace{}, err
		}
		if len(r.UserEmail) > 0 && !router.NewUserMatcher(r.UserEmail).Apply(request) {
			continue
		}
		if len(r.InboundTag) > 0 && !router.NewInboundTagMatcher(r.InboundTag).Apply(request) {
			continue
		}
		cond, err := r.BuildCondition()
		if err != nil {
			return out, nil
		}
		field := "network"
		switch {
		case len(r.Domain) > 0:
			field = "domain"
		case len(r.Ip) > 0:
			field = "ip"
		case len(r.Protocol) > 0:
			field = "protocol"
		case len(r.UserEmail) > 0:
			field = "user"
		case r.PortList != nil:
			field = "port"
		}
		hit := cond.Apply(request)
		out.Checked++
		if len(out.Steps) < 30 || hit {
			out.Steps = append(out.Steps, TraceStep{i + 1, traceSource(r), field, hit})
		}
		if hit {
			out.Saved = r.GetTag()
			break
		}
	}
	out.Snapshot = true
	return out, nil
}
