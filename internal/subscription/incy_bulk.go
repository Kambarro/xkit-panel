package subscription

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"slices"
	"sync"

	"github.com/kambarro/xkit-panel/internal/routing"
)

// One immutable revision of public GeoSite tokens. No names, subscriber links,
// DNS settings, owner exceptions or ad levels are kept across requests.
var incySites struct {
	sync.Mutex
	domains, tokens []string
}

func incyDomainTokens(domains []string) []string {
	incySites.Lock()
	defer incySites.Unlock()
	if !slices.Equal(incySites.domains, domains) {
		incySites.domains = slices.Clone(domains)
		incySites.tokens = routing.DomainTokens(domains)
	}
	return incySites.tokens
}

// IncyAntifilterBody builds the same raw subscription without materializing
// the inner base64 string, the joined body, or a copy of the outer string.
func IncyAntifilterBody(links []string, name string, owner routing.AlwaysRules, level int, dns routing.DNSConfig, ar *AntifilterRules) []byte {
	proxy, blocks, blockIP := ar.linkGroups(owner, level, incyDomainTokens(ar.BlockedDomains))
	cfg := routing.AntifilterIncyRoutingJSON(name, ar.DirectSites, proxy, blocks, ar.DirectIP, ar.ProxyIP, blockIP, dns)
	data, _ := json.Marshal(cfg)
	const prefix = "incy://routing/onadd/"
	n := len(prefix) + base64.RawURLEncoding.EncodedLen(len(data))
	for _, link := range links {
		n += len(link) + 1
	}
	var out bytes.Buffer
	out.Grow(base64.StdEncoding.EncodedLen(n))
	// Both encoders write exclusively to memory. Flush the inner remainder first.
	outer := base64.NewEncoder(base64.StdEncoding, &out)
	for _, link := range links {
		outer.Write([]byte(link))
		outer.Write([]byte{'\n'})
	}
	outer.Write([]byte(prefix))
	inner := base64.NewEncoder(base64.RawURLEncoding, outer)
	inner.Write(data)
	inner.Close()
	outer.Close()
	return out.Bytes()
}
