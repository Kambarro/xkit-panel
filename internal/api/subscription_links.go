package api

import (
	"encoding/json"

	"github.com/kambarro/xkit-panel/internal/subscription"
)

// SubscriptionLinks — единственная сборка ссылок для публичной подписки и админ-превью.
func (s *Server) SubscriptionLinks(uuid, email, name, subID string) []string {
	var specs []subscription.InboundSpec
	rows, _ := s.store.DB().Query(`SELECT tag,protocol,port,network,security,settings,stream,hidden,public_port FROM inbounds WHERE enabled=1 AND in_sub=1 AND tag NOT IN ('api-in','api','tls-dispatcher')`)
	if rows != nil {
		for rows.Next() {
			var tag, protocol, network, security, settingsJ, streamJ string
			var port, hidden, pubPort int
			rows.Scan(&tag, &protocol, &port, &network, &security, &settingsJ, &streamJ, &hidden, &pubPort)
			sp := subscription.ParseInboundSpec(tag, protocol, port, network, security, settingsJ, streamJ)
			// Скрытый inbound публикуется как домен:443 TLS через dispatcher.
			if hidden == 1 && pubPort > 0 {
				sp.Port = pubPort
				sp.Security = "tls"
				var stream map[string]any
				json.Unmarshal([]byte(streamJ), &stream)
				if stream == nil {
					stream = map[string]any{}
				}
				sni := s.domain
				var settings map[string]any
				json.Unmarshal([]byte(settingsJ), &settings)
				if settings != nil {
					if sn, _ := settings["subSni"].(string); sn != "" {
						sni = sn
					}
				}
				stream["tlsSettings"] = map[string]any{"serverName": sni}
				sp.Stream = stream
			}
			specs = append(specs, sp)
		}
		rows.Close()
	}

	// Свой набор клиента важнее группы; nil означает все включённые протоколы.
	if effective, _ := s.store.EffectiveProtocols(email); effective != nil {
		allowed := map[string]bool{}
		for _, tag := range effective {
			allowed[tag] = true
		}
		var filtered []subscription.InboundSpec
		for _, sp := range specs {
			if allowed[sp.Tag] {
				filtered = append(filtered, sp)
			}
		}
		specs = filtered
	}

	var links []string
	if len(specs) > 0 {
		var hosts []subscription.HostEntry
		if masterHosts, _ := s.store.AllMasterHosts(); len(masterHosts) > 0 {
			for _, h := range masterHosts {
				hosts = append(hosts, subscription.HostEntry{Address: h.Address, Port: h.Port, SNI: h.SNI, Label: h.Label})
			}
		}
		links = subscription.LinksFromInboundsHosts(specs, uuid, email, name, hosts, s.domain)
	} else {
		// Старые установки без строк inbounds сохраняют legacy REALITY fallback.
		master := s.master
		master.Address, master.Port, master.SNI = s.domain, 443, s.domain
		links = subscription.ClientLinks(uuid, email, name, master)
	}

	s.EnsureAWGPeerForSub(email)
	if peer, ok := s.AWGPeerBySubID(subID); ok {
		if link := peer.VPNLink(); link != "" {
			links = append(links, link)
		}
	}
	if s.tgMgr != nil {
		links = append(links, s.TGProxyLinks()...)
	}
	return links
}
