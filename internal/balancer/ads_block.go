package balancer

import (
	"log"

	"github.com/kambarro/xkit-panel/internal/routing"
	"github.com/kambarro/xkit-panel/internal/store"
	router "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
)

// adsBlockUserRules — server-side per-user block перед назначениями и catch-all.
func adsBlockUserRules(clients []store.Client, levels map[string]int) ([]*router.RoutingRule, []any) {
	var pb []*router.RoutingRule
	var jsonRules []any
	for _, client := range clients {
		level := levels[client.Email]
		if !client.Enabled || level <= 0 {
			continue
		}
		domains := routing.AdsBlockDomains(level)
		parsed, err := geodata.ParseDomainRules(domains, geodata.Domain_Domain)
		if err != nil {
			log.Printf("ads block %s: %v", client.Email, err)
			continue
		}
		tag := "ads:" + client.Email
		pb = append(pb, &router.RoutingRule{RuleTag: tag, UserEmail: []string{client.Email},
			Domain: parsed, TargetTag: &router.RoutingRule_Tag{Tag: "blackhole"}})
		jsonRules = append(jsonRules, ruleToJSON(tag, client.Email, "blackhole", domains, nil))
	}
	return pb, jsonRules
}
