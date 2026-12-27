// Package realityanchor — починка и восстановление REALITY-якоря :443
// (этап 1.4, шаг 2.6). Логика перенесена из internal/api; работа с живым Xray,
// сборка inbound-JSON, добавление клиентов и синк фаервола приходят извне —
// пакет не знает про *api.Server.
package realityanchor

import (
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"

	"github.com/kambarro/xkit-panel/internal/httpx"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/util"
)

// API — починка якоря.
type API struct {
	Store *store.Store
	// Tag — тег якоря (api.realityAnchorTag).
	Tag string
	// Domain — домен мастера для SNI по умолчанию.
	Domain func() string
	// ConfigPath — путь к постоянному config.json мастера (переопределяется в тестах).
	ConfigPath       func() string
	AddInbound       func(ctx context.Context, inboundJSON string) error
	InboundExists    func(ctx context.Context, tag string) bool
	BuildInboundJSON func(ib store.Inbound) string
	AddClients       func(r *http.Request, ib store.Inbound)
	SyncFirewall     func()
	GenKeys          func() (priv, pub string, err error)
	RestoreOnly      bool // Doctor must not generate a replacement identity.
}

// Deps — зависимости домена.
type Deps = API

// New — конструктор.
func New(d Deps) *API { a := d; return &a }

func (a *API) domain() string {
	if a.Domain == nil {
		return ""
	}
	return a.Domain()
}

func (a *API) configPath() string {
	if a.ConfigPath == nil {
		return ""
	}
	return a.ConfigPath()
}

// EnsureAnchorDB гарантирует наличие записи якоря в БД из постоянного config.json
// (без генерации новых ключей и без AddInbound). Вызывается при старте панели
// ДО RestoreInbounds: установочный vless-reality из config.json подхватывается в
// БД, а обычный цикл восстановления добавляет его в живой Xray только при
// отсутствии (без дублирующего порта). Если якоря в конфиге нет — НЕ фабрикует
// новый; возвращает nil.
func (a *API) EnsureAnchorDB() error {
	ib, err := a.Store.GetInbound(a.Tag)
	if err != nil {
		return err
	}
	if ib != nil {
		return nil // уже есть — не трогаем ключи/порт
	}
	ib, err = a.anchorFromConfig()
	if err != nil {
		return err
	}
	if ib == nil {
		return nil // нет якоря в config.json — не создаём
	}
	ib.Enabled = true
	return a.Store.UpsertInbound(*ib)
}

// Fix включает якорь не только в SQLite, но и в работающем Xray.
func (a *API) Fix(r *http.Request) error {
	if a.AddInbound == nil || a.InboundExists == nil {
		return fmt.Errorf("xray gRPC недоступен")
	}
	ib, err := a.Store.GetInbound(a.Tag)
	if err != nil {
		return err
	}
	// Keep a disabled row so legacy subscription fallback cannot advertise a failed add.
	missing := ib == nil
	if ib == nil {
		ib, err = a.anchorFromMaster()
		if err != nil {
			return err
		}
		ib.Enabled = false
	}
	if a.RestoreOnly && (ib.Protocol != "vless" || ib.Security != "reality") {
		return fmt.Errorf("не подтверждены настройки REALITY")
	}
	if missing {
		if err := a.Store.UpsertInbound(*ib); err != nil {
			return err
		}
	}
	if !a.InboundExists(r.Context(), a.Tag) {
		if err := a.AddInbound(r.Context(), a.BuildInboundJSON(*ib)); err != nil {
			return fmt.Errorf("поднять %s: %w", a.Tag, err)
		}
	}
	// EffectiveProtocols reads enabled when AddClients runs.
	if !ib.Enabled {
		if err := a.Store.SetInboundEnabled(a.Tag, true); err != nil {
			return err
		}
		ib.Enabled = true
	}
	if a.AddClients != nil {
		a.AddClients(r, *ib)
	}
	if a.SyncFirewall != nil {
		a.SyncFirewall()
	}
	return nil
}

// anchorFromMaster восстанавливает запись БД из постоянного config.json.
// Создание нового якоря разрешено только вне режима RestoreOnly.
func (a *API) anchorFromMaster() (*store.Inbound, error) {
	ib, err := a.anchorFromConfig()
	if err != nil {
		return nil, err
	}
	if ib != nil {
		return ib, nil
	}
	if a.RestoreOnly {
		return nil, fmt.Errorf("нет сохранённого входа REALITY. Восстановите резервную копию")
	}
	return a.newAnchor()
}

// anchorFromConfig ищет якорь в постоянном config.json и строит запись БД с
// оригинальными ключами/портом из конфига (без генерации новых). Возвращает
// (nil, nil) если якоря в конфиге нет или конфиг отсутствует.
func (a *API) anchorFromConfig() (*store.Inbound, error) {
	data, err := os.ReadFile(a.configPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("прочитать config.json: %w", err)
	}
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
		if httpx.UnmarshalLogged(raw, &candidate) != nil || candidate.Tag != a.Tag {
			continue
		}
		var stream map[string]any
		if err := json.Unmarshal(candidate.Stream, &stream); err != nil {
			return nil, fmt.Errorf("%s streamSettings: %w", a.Tag, err)
		}
		network, _ := stream["network"].(string)
		security, _ := stream["security"].(string)
		settings := a.subscriptionSettings(candidate.Settings, stream)
		settingsJSON := httpx.MarshalLogged(settings)
		return &store.Inbound{
			Tag: a.Tag, Protocol: candidate.Protocol, Port: candidate.Port,
			Listen: candidate.Listen, Network: network, Security: security,
			Settings: string(settingsJSON), Stream: string(candidate.Stream), Enabled: true, InSub: true,
		}, nil
	}
	return nil, nil
}

func (a *API) subscriptionSettings(raw json.RawMessage, stream map[string]any) map[string]any {
	settings := map[string]any{}
	_ = httpx.UnmarshalLogged(raw, &settings)
	settings["clients"] = []any{}
	settings["decryption"] = "none"
	settings["realityPub"] = os.Getenv("XKIT_REALITY_PUB")
	sid := os.Getenv("XKIT_REALITY_SID")
	sni := os.Getenv("XKIT_REALITY_SNI")
	if rs, ok := stream["realitySettings"].(map[string]any); ok {
		// A fresh install has unrelated environment keys. When importing an
		// existing listener, derive the advertised key from the listener itself.
		if priv, ok := rs["privateKey"].(string); ok {
			if raw, e := base64.RawURLEncoding.DecodeString(priv); e == nil {
				if key, e := ecdh.X25519().NewPrivateKey(raw); e == nil {
					settings["realityPub"] = base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
				}
			}
		}
		if ids, ok := rs["shortIds"].([]any); ok && len(ids) > 0 {
			if first, ok := ids[0].(string); ok {
				sid = first
			}
		}
		if sni == "" {
			if names, ok := rs["serverNames"].([]any); ok && len(names) > 0 {
				sni, _ = names[0].(string)
			}
		}
	}
	if sni == "" {
		sni = a.domain()
	}
	settings["realitySid"] = sid
	settings["realitySni"] = sni
	return settings
}

func (a *API) newAnchor() (*store.Inbound, error) {
	priv := os.Getenv("XKIT_REALITY_PRIV")
	pub := os.Getenv("XKIT_REALITY_PUB")
	if priv == "" || pub == "" {
		var err error
		if a.GenKeys == nil {
			return nil, fmt.Errorf("генератор ключей недоступен")
		}
		priv, pub, err = a.GenKeys()
		if err != nil {
			return nil, fmt.Errorf("создать REALITY-ключи: %w", err)
		}
	}
	sid := os.Getenv("XKIT_REALITY_SID")
	if sid == "" {
		sid = util.RandomHex(4)
	}
	sni := os.Getenv("XKIT_REALITY_SNI")
	if sni == "" {
		sni = a.domain()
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
	settingsJSON := httpx.MarshalLogged(settings)
	streamJSON := httpx.MarshalLogged(stream)
	return &store.Inbound{
		Tag: a.Tag, Protocol: "vless", Port: 443, Listen: "0.0.0.0",
		Network: "tcp", Security: "reality", Settings: string(settingsJSON),
		Stream: string(streamJSON), Enabled: true, InSub: true,
	}, nil
}
