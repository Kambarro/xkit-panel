package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/kambarro/xkit-panel/internal/routing"
)

func decodeOwnerPolicy(raw string) (routing.AlwaysRules, error) {
	var ar routing.AlwaysRules
	if raw == "" {
		return ar, nil
	}
	if !strings.HasPrefix(strings.TrimSpace(raw), "{") || json.Unmarshal([]byte(raw), &ar) != nil {
		return routing.AlwaysRules{}, fmt.Errorf("invalid owner routing")
	}
	return routing.ValidateAlwaysRules(ar)
}
func (s *Store) AlwaysRulesChecked() (routing.AlwaysRules, error) {
	var raw string
	if err := s.db.QueryRow(`SELECT COALESCE((SELECT value FROM settings WHERE key='always_rules'),'')`).Scan(&raw); err != nil {
		return routing.AlwaysRules{}, err
	}
	return decodeOwnerPolicy(raw)
}

// SubscriptionPolicy is the immutable routing input for one response.
type SubscriptionPolicy struct {
	Mode   string
	Base   routing.BaseRules
	Always routing.AlwaysRules
	DNS    routing.DNSConfig
	Ads    int
}

// One SQLite statement sees one revision, including both halves of a DNS update.
// Missing settings inherit defaults; read failures must not silently reset policy.
func (s *Store) ReadSubscriptionPolicy(ctx context.Context, email string) (SubscriptionPolicy, error) {
	var p SubscriptionPolicy
	var mode, base, always, domestic, remote string
	var hasNodes bool
	err := s.db.QueryRowContext(ctx, `SELECT ads_block,EXISTS(SELECT 1 FROM nodes WHERE enabled=1),
 COALESCE((SELECT value FROM settings WHERE key='routing_mode'),''),
 COALESCE((SELECT value FROM settings WHERE key='default_routing'),''),
 COALESCE((SELECT value FROM settings WHERE key='always_rules'),''),
 COALESCE((SELECT value FROM settings WHERE key='dns_domestic'),''),
 COALESCE((SELECT value FROM settings WHERE key='dns_remote'),'') FROM clients WHERE email=?`, email).Scan(&p.Ads, &hasNodes, &mode, &base, &always, &domestic, &remote)
	if err != nil {
		return SubscriptionPolicy{}, err
	}
	if p.Ads < 0 || p.Ads > 2 {
		return SubscriptionPolicy{}, fmt.Errorf("invalid ad filter level")
	}
	if err = validateRoutingMode(mode); err != nil {
		return SubscriptionPolicy{}, err
	}
	p.Mode = effectiveRoutingMode(mode, hasNodes)
	var dr DefaultRouting
	if base == "" {
		dr = BuiltinDefaultRouting()
	} else if !strings.HasPrefix(strings.TrimSpace(base), "{") || json.Unmarshal([]byte(base), &dr) != nil {
		return SubscriptionPolicy{}, fmt.Errorf("invalid default routing")
	}
	p.Base = routing.BaseRules{DirectSites: dr.DirectSites, ProxySites: dr.ProxySites, BlockSites: dr.BlockSites, DirectIP: dr.DirectIP, ProxyIP: dr.ProxyIP, BlockIP: dr.BlockIP}
	p.Always, err = decodeOwnerPolicy(always)
	if err != nil {
		return SubscriptionPolicy{}, err
	}
	p.DNS, err = routing.ValidateDNS(routing.DNSConfig{Domestic: domestic, Remote: strings.FieldsFunc(remote, func(r rune) bool { return r == '\n' || r == ',' })})
	if err != nil {
		return SubscriptionPolicy{}, err
	}
	return p, nil
}
