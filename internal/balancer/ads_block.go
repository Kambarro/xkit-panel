package balancer

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sync"

	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
	router "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/platform"
)

// Only cache immutable preset tokens and references, never subscriber lists.
// A replaced GeoSite file must pass validation again, even at the same path.
type adsPreset struct {
	file    os.FileInfo
	tokens  []string
	domains []*geodata.DomainRule
}

var adsCache struct {
	sync.Mutex
	presets [3]adsPreset
}

func compiledAds(level int) (adsPreset, error) {
	adsCache.Lock()
	defer adsCache.Unlock()
	info, err := os.Stat(platform.GetAssetLocation(geodata.DefaultGeoSiteDat))
	cached := adsCache.presets[level]
	if err == nil && cached.file != nil && os.SameFile(info, cached.file) && info.Size() == cached.file.Size() && info.ModTime().Equal(cached.file.ModTime()) {
		return cached, nil
	}
	tokens := routing.AdsBlockDomains(level)
	parsed, err := geodata.ParseDomainRules(tokens, geodata.Domain_Domain)
	if err != nil {
		return adsPreset{}, fmt.Errorf("ads level %d: %w", level, err)
	}
	preset := adsPreset{file: info, tokens: tokens, domains: parsed}
	adsCache.presets[level] = preset
	return preset, nil
}

// Level zero and disabled accounts never produce a rule. Empty user fields
// would make an Xray rule global, so a group must have at least one member.
func adsBlockUserRules(clients []store.Client, levels map[string]int) ([]*router.RoutingRule, []any, error) {
	var groups [3][]string
	for _, cl := range clients {
		if !cl.Enabled {
			continue
		}
		level := levels[cl.Email]
		if level == 0 {
			continue
		}
		if level < 0 || level >= len(groups) || cl.Email == "" {
			return nil, nil, fmt.Errorf("invalid ad filter membership")
		}
		groups[level] = append(groups[level], cl.Email)
	}
	var pb []*router.RoutingRule
	var raw []any
	for level, users := range groups {
		if len(users) == 0 {
			continue
		}
		slices.Sort(users)
		users = slices.Compact(users)
		preset, err := compiledAds(level)
		if err != nil {
			return nil, nil, err
		}
		// ListRules exposes tags but not membership. Detect swaps even at equal size.
		encoded, err := json.Marshal(users)
		if err != nil {
			return nil, nil, err
		}
		digest := sha256.Sum256(encoded)
		tag := fmt.Sprintf("ads:v1:%d:%x", level, digest[:16])
		pb = append(pb, &router.RoutingRule{RuleTag: tag, UserEmail: users, Domain: preset.domains, TargetTag: &router.RoutingRule_Tag{Tag: "blackhole"}})
		raw = append(raw, map[string]any{"type": "field", "ruleTag": tag, "user": users, "outboundTag": "blackhole", "domain": preset.tokens})
	}
	return pb, raw, nil
}
