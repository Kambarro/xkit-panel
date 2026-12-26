package balancer

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/kambarro/xkit-panel/internal/xray"
	"github.com/xtls/xray-core/app/router"
	cmd "github.com/xtls/xray-core/app/router/command"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"go4.org/netipx"
	"google.golang.org/protobuf/proto"
)

type guardMatch struct {
	rule       *router.RoutingRule
	cond       router.Condition
	boundaries []netip.Addr
}

// ListRule omits conditions. Probe each explicit destination and a member of
// each geo set without a sticky assignment, respecting earlier exceptions.
func guardRouteDrift(ctx context.Context, xc *xray.Client, inbound string, rules []*router.RoutingRule) (bool, error) {
	var policy []guardMatch
	assets := make(guardIPAssets)
	for _, r := range rules {
		if len(r.UserEmail) != 0 {
			continue
		}
		policy = append(policy, guardMatch{rule: r})
		tag := strings.TrimPrefix(r.GetRuleTag(), xray.ManagedAWGRulePrefix)
		if !isRoutingGuard(tag) || strings.HasSuffix(tag, "-rest") {
			continue
		}
		rc := &cmd.RoutingContext{InboundTag: inbound, Network: xnet.Network_TCP, TargetPort: 443}
		if isManagedAWGRule(r.GetRuleTag()) {
			rc.InboundTag = xray.ManagedAWGInboundTag
			rc.SourceIPs = [][]byte{xray.ManagedAWGVerifiedSource.AsSlice()}
		}
		check := func(domain string, ip []byte, first bool) (*guardMatch, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			rc.TargetDomain = domain
			rc.TargetIPs = nil
			if ip != nil {
				rc.TargetIPs = [][]byte{ip}
			}
			req := cmd.AsRoutingContext(rc)
			for i := range policy {
				m := &policy[i]
				if m.cond == nil {
					var err error
					m.cond, err = m.rule.BuildCondition()
					if err != nil {
						return nil, err
					}
				}
				if !m.cond.Apply(req) {
					continue
				}
				// Check the first exception, but keep looking locally for a real deny.
				if m.rule != r && !first {
					return m, nil
				}
				got, err := xc.TestRoutingContext(ctx, rc)
				if err != nil {
					return nil, err
				}
				if got.GetOutboundTag() != m.rule.GetTag() {
					return nil, errRoutingDrift
				}
				return m, nil
			}
			return nil, fmt.Errorf("no matching route for probe")
		}
		if err := guardDestinations(r, assets, check); err != nil {
			if err == errRoutingDrift {
				return true, nil
			}
			return false, fmt.Errorf("routing: %s: %w", tag, err)
		}
	}
	return false, nil
}

func guardDestinations(r *router.RoutingRule, assets guardIPAssets, check func(string, []byte, bool) (*guardMatch, error)) error {
	if strings.HasSuffix(r.GetRuleTag(), "-ip") && len(r.Ip) == 0 {
		return fmt.Errorf("no IP probe")
	}
	for _, d := range r.Domain {
		domains := []*geodata.Domain{d.GetCustom()}
		var attrs geodata.AttributeMatcher
		if geo := d.GetGeosite(); geo != nil {
			var sites geodata.GeoSiteList
			if err := readGuardAsset(geo.File, &sites); err != nil {
				return err
			}
			if geo.Attrs != "" {
				attrs = geodata.NewAllAttrsMatcher(geo.Attrs)
			}
			for _, site := range sites.Entry {
				if strings.EqualFold(site.Code, geo.Code) {
					domains = site.Domain
					break
				}
			}
		}
		checked := false
		for _, domain := range domains {
			if domain.GetValue() == "" || domain.Type == geodata.Domain_Regex || attrs != nil && !attrs.Match(domain) {
				continue
			}
			hit, err := check(domain.Value, nil, !checked)
			if err != nil {
				return err
			}
			checked = true
			if hit.rule == r {
				break
			}
		}
		if !checked {
			return fmt.Errorf("no domain probe")
		}
	}
	for _, ip := range r.Ip {
		if ip.GetCustom().GetReverseMatch() || ip.GetGeoip().GetReverseMatch() {
			return fmt.Errorf("cannot verify inverted IP guard")
		}
		cidrs, err := assets.cidrs(ip)
		if err != nil {
			return err
		}
		first := true
	set:
		for _, cidr := range cidrs {
			p := guardPrefix(cidr)
			if !p.IsValid() {
				return fmt.Errorf("invalid IP probe prefix")
			}
			for addr := p.Addr(); p.Contains(addr); {
				hit, err := check("", addr.AsSlice(), first)
				if err != nil {
					return err
				}
				if hit.rule == r || len(hit.rule.Ip) == 0 {
					break set
				}
				first = false
				if p.IsSingleIP() {
					break
				}
				addr, err = hit.nextBoundary(addr, assets)
				if err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Several categories can share one large file. Never cache across receipts.
type guardIPAssets map[string]*geodata.GeoIPList

func (assets guardIPAssets) cidrs(ip *geodata.IPRule) ([]*geodata.CIDR, error) {
	if geo := ip.GetGeoip(); geo != nil {
		ips := assets[geo.File]
		if ips == nil {
			ips = new(geodata.GeoIPList)
			if err := readGuardAsset(geo.File, ips); err != nil {
				return nil, err
			}
			assets[geo.File] = ips
		}
		for _, entry := range ips.Entry {
			if strings.EqualFold(entry.Code, geo.Code) && len(entry.Cidr) != 0 {
				return entry.Cidr, nil
			}
		}
		return nil, fmt.Errorf("no IP probe for %s", geo.Code)
	}
	return []*geodata.CIDR{ip.GetCustom().GetCidr()}, nil
}

func guardPrefix(cidr *geodata.CIDR) netip.Prefix {
	addr, _ := netip.AddrFromSlice(cidr.GetIp())
	return netip.PrefixFrom(addr, int(cidr.GetPrefix())).Masked()
}

// The winning exception stays true until a prefix ends (or starts for
// inverted matches). Index only rules that actually mask a guard probe.
func (m *guardMatch) nextBoundary(addr netip.Addr, assets guardIPAssets) (netip.Addr, error) {
	if m.boundaries == nil {
		m.boundaries = make([]netip.Addr, 0, len(m.rule.Ip))
		for _, ip := range m.rule.Ip {
			cidrs, err := assets.cidrs(ip)
			if err != nil {
				return netip.Addr{}, err
			}
			reverse := ip.GetCustom().GetReverseMatch() || ip.GetGeoip().GetReverseMatch()
			for _, cidr := range cidrs {
				p := guardPrefix(cidr)
				if !p.IsValid() {
					return netip.Addr{}, fmt.Errorf("invalid IP exception prefix")
				}
				boundary := p.Addr()
				if !reverse {
					boundary = netipx.PrefixLastIP(p).Next()
				}
				m.boundaries = append(m.boundaries, boundary)
			}
		}
		slices.SortFunc(m.boundaries, netip.Addr.Compare)
	}
	i := sort.Search(len(m.boundaries), func(i int) bool { return addr.Less(m.boundaries[i]) })
	if i == len(m.boundaries) {
		return netip.Addr{}, nil
	}
	return m.boundaries[i], nil
}

func readGuardAsset(file string, list proto.Message) error {
	path, err := filesystem.ResolveAsset(file)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return proto.Unmarshal(data, list)
}
