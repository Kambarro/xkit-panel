package store

import (
	"context"
	"strings"

	"github.com/kambarro/xkit-panel/internal/routing"
)

func (s *Store) DNSSettings() routing.DNSConfig {
	rawRemote := s.GetSetting("dns_remote", "")
	remote := strings.FieldsFunc(rawRemote, func(r rune) bool { return r == '\n' || r == ',' })
	return routing.DNSOrDefault([]routing.DNSConfig{{
		Domestic: s.GetSetting("dns_domestic", ""),
		Remote:   remote,
	}})
}

func (s *Store) SetDNSSettings(cfg routing.DNSConfig) error {
	_, err := s.ApplyRoutingSettings(context.Background(), RoutingSettingsPatch{DNS: &cfg})
	return err
}
