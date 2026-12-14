package antifilter

import (
	"context"
	"errors"
	"github.com/kambarro/xkit-panel/internal/store"
	"net/netip"
)

// TraceSources reports membership in verified input files, not proof of a live
// routing decision. Never fetch, trust a manifest path or guess from a merged CIDR.
func (m *Manager) TraceSources(ctx context.Context, st store.AntifilterState, ip netip.Addr) ([]string, error) {
	if st.Source != "live" && st.Source != "cache" {
		return nil, nil
	}
	var hits []string
	seen := map[string]bool{}
	for _, name := range st.Sources {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		switch name {
		case "ipresolve", "subnet", "community", "allyouneed":
		default:
			return nil, errors.New("unknown list")
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		data, err := readAsset(m.cachePath(name))
		if err != nil || st.Digests[name] == "" || digest(data) != st.Digests[name] {
			return nil, errors.New("source unavailable")
		}
		prefixes, err := ParseCIDRLines(data)
		if err != nil {
			return nil, err
		}
		var best netip.Prefix
		for _, p := range prefixes {
			if p.Contains(ip) && p.Bits() > best.Bits() {
				best = p
			}
		}
		if best.IsValid() {
			hits = append(hits, name+".lst · "+best.String())
		}
	}
	return hits, ctx.Err()
}
