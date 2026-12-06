package xray

import router "github.com/xtls/xray-core/app/router"

const (
	ManagedAWGInboundTag = "xkit-awg-managed"
	ManagedAWGRulePrefix = "xkit-awg-"
	ManagedAWGDenyTag    = ManagedAWGRulePrefix + "deny"
)

// IsCatchAllRule identifies broad port/network fallbacks before which managed
// user and survey rules must be inserted. Restricted policy rules keep priority.
func IsCatchAllRule(r *router.RoutingRule) bool {
	if r == nil || len(r.UserEmail) > 0 || len(r.InboundTag) > 0 || len(r.Domain) > 0 || len(r.Ip) > 0 ||
		len(r.SourceIp) > 0 || r.SourcePortList != nil || len(r.Protocol) > 0 || len(r.Attributes) > 0 ||
		len(r.LocalIp) > 0 || r.LocalPortList != nil || r.VlessRouteList != nil || len(r.Process) > 0 || len(r.LocalOs) > 0 {
		return false
	}
	if r.PortList != nil {
		for _, p := range r.PortList.Range {
			if p.From == 0 && p.To == 65535 {
				return true
			}
		}
		return false
	}
	return len(r.Networks) > 0
}
