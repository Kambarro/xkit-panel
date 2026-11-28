package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"

	"github.com/kambarro/xkit-panel/internal/store"
)

const realityAnchorTag = "vless-reality"

// fixReality включает якорь не только в SQLite, но и в работающем Xray.
func (s *Server) fixReality(r *http.Request) error {
	if s.xray == nil {
		return fmt.Errorf("xray gRPC недоступен")
	}
	ib, err := s.store.GetInbound(realityAnchorTag)
	if err != nil {
		return err
	}
	if ib == nil {
		ib, err = s.realityAnchorFromMaster()
		if err != nil {
			return err
		}
	}
	ib.Enabled = true
	// enabled должен быть записан до addClientsToInbound: EffectiveProtocols читает БД.
	if err := s.store.UpsertInbound(*ib); err != nil {
		return err
	}
	if !s.xrayInboundExists(r.Context(), realityAnchorTag) {
		if err := s.xray.AddInbound(r.Context(), buildInboundJSON(*ib)); err != nil {
			_ = s.store.SetInboundEnabled(realityAnchorTag, false)
			return fmt.Errorf("поднять %s: %w", realityAnchorTag, err)
		}
	}
	s.addClientsToInbound(r, *ib)
	s.syncFirewall()
	return nil
}

// realityAnchorFromMaster восстанавливает запись БД из постоянного config.json.
// Если конфига нет, создаёт эквивалент установочного vless-reality:443.
func (s *Server) realityAnchorFromMaster() (*store.Inbound, error) {
	if data, err := os.ReadFile(masterConfigPath); err == nil {
		var cfg struct {
			Inbounds []json.RawMessage `json:"inbounds"`
		}
		if err := json.Unmarshal(data, &cfg); err != nil {
			return nil, fmt.Errorf("config.json: %w", err)
		}
		for _, raw := range cfg.Inbounds {
			var candidate struct {
				Tag      string          `json:"tag"`
				Protocol string          `json:"protocol"`
				Port     int             `json:"port"`
				Listen   string          `json:"listen"`
				Settings json.RawMessage `json:"settings"`
				Stream   json.RawMessage `json:"streamSettings"`
			}
			if json.Unmarshal(raw, &candidate) != nil || candidate.Tag != realityAnchorTag {
				continue
			}
			var stream map[string]any
			if err := json.Unmarshal(candidate.Stream, &stream); err != nil {
				return nil, fmt.Errorf("%s streamSettings: %w", realityAnchorTag, err)
			}
			network, _ := stream["network"].(string)
			security, _ := stream["security"].(string)
			settings := s.realitySubscriptionSettings(candidate.Settings, stream)
			settingsJSON, _ := json.Marshal(settings)
			return &store.Inbound{
				Tag: realityAnchorTag, Protocol: candidate.Protocol, Port: candidate.Port,
				Listen: candidate.Listen, Network: network, Security: security,
				Settings: string(settingsJSON), Stream: string(candidate.Stream), Enabled: true, InSub: true,
			}, nil
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("прочитать config.json: %w", err)
	}
	return s.newRealityAnchor()
}

func (s *Server) realitySubscriptionSettings(raw json.RawMessage, stream map[string]any) map[string]any {
	settings := map[string]any{}
	_ = json.Unmarshal(raw, &settings)
	settings["clients"] = []any{}
	settings["decryption"] = "none"
	settings["realityPub"] = os.Getenv("XKIT_REALITY_PUB")
	sid := os.Getenv("XKIT_REALITY_SID")
	sni := os.Getenv("XKIT_REALITY_SNI")
	if rs, ok := stream["realitySettings"].(map[string]any); ok {
		if sid == "" {
			if ids, ok := rs["shortIds"].([]any); ok && len(ids) > 0 {
				sid, _ = ids[0].(string)
			}
		}
		if sni == "" {
			if names, ok := rs["serverNames"].([]any); ok && len(names) > 0 {
				sni, _ = names[0].(string)
			}
		}
	}
	if sni == "" {
		sni = s.domain
	}
	settings["realitySid"] = sid
	settings["realitySni"] = sni
	return settings
}

func (s *Server) newRealityAnchor() (*store.Inbound, error) {
	priv := os.Getenv("XKIT_REALITY_PRIV")
	pub := os.Getenv("XKIT_REALITY_PUB")
	if priv == "" || pub == "" {
		var err error
		priv, pub, err = genRealityKeys()
		if err != nil {
			return nil, fmt.Errorf("создать REALITY-ключи: %w", err)
		}
	}
	sid := os.Getenv("XKIT_REALITY_SID")
	if sid == "" {
		sid = randHex(4)
	}
	sni := os.Getenv("XKIT_REALITY_SNI")
	if sni == "" {
		sni = s.domain
	}
	dest := os.Getenv("XKIT_REALITY_DEST")
	if dest == "" {
		dest = "127.0.0.1:8443"
	}
	settings := map[string]any{
		"clients": []any{}, "decryption": "none", "realityPub": pub, "realitySid": sid, "realitySni": sni,
	}
	stream := map[string]any{
		"network": "tcp", "security": "reality", "realitySettings": map[string]any{
			"show": false, "dest": dest, "xver": 0, "serverNames": []string{sni},
			"privateKey": priv, "shortIds": []string{sid},
		},
	}
	settingsJSON, _ := json.Marshal(settings)
	streamJSON, _ := json.Marshal(stream)
	return &store.Inbound{
		Tag: realityAnchorTag, Protocol: "vless", Port: 443, Listen: "0.0.0.0",
		Network: "tcp", Security: "reality", Settings: string(settingsJSON),
		Stream: string(streamJSON), Enabled: true, InSub: true,
	}, nil
}
