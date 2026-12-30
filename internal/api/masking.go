package api

// Маскировка по умолчанию: все прячущиеся TCP-протоколы за ОДНИМ 443.
// Цепочка: клиент → :443 REALITY (vless-reality) → [не-REALITY трафик] →
// TLS-dispatcher 127.0.0.1:9443 (LE-сертификат домена) → fallbacks по path/alpn →
// ws/xhttp/grpc/vmess inbound'ы на 127.0.0.1 (внутренние порты = косметика).
// Снаружи открыт ОДИН TCP-порт. Клиентские ссылки — все домен:443 security=tls.
// Что спрятать нельзя (trojan/ss2022 — нет path/SNI-зацепки; UDP — другой транспорт)
// честно помечается и НЕ прячется. Порт hidden-протокола менять нельзя.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"

	"github.com/kambarro/xkit-panel/internal/balancer"
	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"google.golang.org/protobuf/proto"
)

const (
	dispatcherTag  = "tls-dispatcher"
	dispatcherPort = 9443 // 127.0.0.1, внутренний TLS-терминатор за REALITY
	publicTLS443   = 443
)

// hideable — протоколы, которые НАДЁЖНО прячутся за 443 через VLESS TLS-fallback.
// ws (GET Upgrade) — проверено реальным подключением. xhttp (POST body) и grpc (h2)
// через fallback молча не работают — их НЕ прячем (честный красный бейдж, свой порт).
// trojan/shadowsocks — нет path/SNI-зацепки; hysteria2 — UDP. Тоже не прячем.
func hideable(protocol, network string) bool {
	if protocol != "vless" && protocol != "vmess" {
		return false
	}
	return network == "ws"
}

// maskBadge — честный уровень маскировки для UI.
// green: за 443, неотличим от сайта; orange: UDP (обфускация, но свой порт);
// red: свой TCP-порт, виден провайдеру.
func maskBadge(ib store.Inbound) (level, labelRu, labelEn string) {
	if ib.Hidden {
		return "green", "за 443 · неотличим от сайта", "behind 443 · looks like a website"
	}
	if ib.Protocol == "vless" && ib.Security == "reality" && ib.Port == 443 {
		return "green", "443 · REALITY-маскировка", "443 · REALITY masking"
	}
	if ib.Protocol == "hysteria2" || ib.Protocol == "hysteria" {
		return "orange", fmt.Sprintf("UDP :%d · обфускация, за TCP-443 не спрятать", ib.Port), fmt.Sprintf("UDP :%d · obfuscated, cannot share TCP 443", ib.Port)
	}
	if ib.Network == "xhttp" || ib.Network == "grpc" || ib.Protocol == "trojan" || ib.Protocol == "shadowsocks" {
		return "red", fmt.Sprintf("свой порт :%d · спрятать за 443 нельзя", ib.Port), fmt.Sprintf("own port :%d · cannot hide behind 443", ib.Port)
	}
	return "red", fmt.Sprintf("свой порт :%d · виден провайдеру", ib.Port), fmt.Sprintf("own port :%d · visible to ISP", ib.Port)
}

// ensureDispatcher — создаёт/обновляет внутренний TLS-dispatcher inbound.
// REALITY dest=:9443 → dispatcher терминирует TLS (LE домена) → fallbacks по path/alpn.
func (s *Server) ensureDispatcher(r *http.Request) error {
	s.dispatcherMu.Lock()
	defer s.dispatcherMu.Unlock()
	ibs, err := s.store.AllInbounds()
	if err != nil {
		return err
	}
	var old *store.Inbound
	var fallbacks []map[string]any
	for _, ib := range ibs {
		if ib.Tag == dispatcherTag {
			old = &ib
			continue
		}
		if !ib.Enabled || !ib.Hidden {
			continue
		}
		var stream map[string]any
		unmarshalJSONLogged([]byte(ib.Stream), &stream)
		fb := map[string]any{"dest": ib.Port, "xver": 0}
		if ws, ok := stream["wsSettings"].(map[string]any); ok {
			if p, _ := ws["path"].(string); p != "" {
				fb["path"] = p
			}
		}
		if xhttp, ok := stream["xhttpSettings"].(map[string]any); ok {
			if p, _ := xhttp["path"].(string); p != "" {
				fb["path"] = p
			}
		}
		if grpc, ok := stream["grpcSettings"].(map[string]any); ok {
			if sn, _ := grpc["serviceName"].(string); sn != "" {
				// gRPC fallback по path /serviceName (БЕЗ alpn h2 — иначе перехватывает
				// весь h2-трафик включая подписки/панель, ломая их: 000).
				fb["path"] = "/" + sn
			}
		}
		fallbacks = append(fallbacks, fb)
	}
	// default fallback → plaintext nginx :8081 (camo+panel+sub). НЕ :8443 (ssl) —
	// dispatcher уже снял TLS, шлёт plaintext; nginx ssl-порт его не примет (000).
	fallbacks = append(fallbacks, map[string]any{"dest": 8081, "xver": 0})

	settings := map[string]any{"clients": []any{}, "decryption": "none", "fallbacks": fallbacks}
	stream := map[string]any{
		"network":  "tcp",
		"security": "tls",
		"tlsSettings": map[string]any{
			"certificates": []any{map[string]any{
				"certificateFile": "/etc/letsencrypt/live/" + s.domain + "/fullchain.pem",
				"keyFile":         "/etc/letsencrypt/live/" + s.domain + "/privkey.pem",
			}},
			"alpn": []string{"http/1.1"},
		},
	}
	sj := marshalJSONLogged(settings)
	stj := marshalJSONLogged(stream)
	disp := store.Inbound{
		Tag: dispatcherTag, Protocol: "vless", Port: dispatcherPort, Listen: "127.0.0.1",
		Network: "tcp", Security: "tls", Settings: string(sj), Stream: string(stj), Enabled: true,
	}
	if err := s.syncDispatcher(r.Context(), old, disp); err != nil {
		return err
	}
	// REALITY :443 dest → dispatcher. Конфиг-файловый reality: правим ФАЙЛ (персист),
	// горячо пересоздаём inbound с клиентами (иначе после рестарта xray dest=старый).
	if rib, _ := s.store.GetInbound("vless-reality"); rib != nil {
		var st map[string]any
		unmarshalJSONLogged([]byte(rib.Stream), &st)
		if rs, ok := st["realitySettings"].(map[string]any); ok {
			newDest := fmt.Sprintf("127.0.0.1:%d", dispatcherPort)
			if cur, _ := rs["dest"].(string); cur != newDest {
				rs["dest"] = newDest
				st["realitySettings"] = rs
				stj := marshalJSONLogged(st)
				rib.Stream = string(stj)
				s.store.UpsertInbound(*rib)
				// персист в config.json (источник при рестарте xray)
				s.patchRealityDestInConfig(newDest)
				// горячо: пересоздать reality inbound + клиенты (краткий разрыв, один раз при миграции)
				if s.xray != nil {
					ctx := r.Context()
					_ = s.xray.RemoveInbound(ctx, "vless-reality")
					if err := s.xray.AddInbound(ctx, buildInboundJSON(*rib)); err == nil {
						clients, _ := s.store.EnabledClients()
						for _, c := range clients {
							if s.store.ProtocolAllowed(c.Email, "vless-reality") {
								s.xray.AddUserProto(ctx, "vless-reality", c.Email, c.UUID, "xtls-rprx-vision", "vless")
							}
						}
					}
				}
			}
		}
	}
	return nil
}

// Only the generated fallback table may differ. Never replay arbitrary settings as a rollback.
func dispatcherSnapshot(old, desired store.Inbound) bool {
	desired.Settings = old.Settings
	if old != desired {
		return false
	}
	var cfg struct {
		Clients    []json.RawMessage `json:"clients"`
		Decryption string            `json:"decryption"`
		Fallbacks  []struct {
			Dest int    `json:"dest"`
			Path string `json:"path,omitempty"`
			Xver int    `json:"xver"`
		} `json:"fallbacks"`
	}
	if json.Unmarshal([]byte(old.Settings), &cfg) != nil || cfg.Decryption != "none" || len(cfg.Clients) != 0 || cfg.Clients == nil || len(cfg.Fallbacks) == 0 || string(marshalJSONLogged(cfg)) != old.Settings {
		return false
	}
	for i, fb := range cfg.Fallbacks {
		if fb.Xver != 0 || fb.Dest < 1 || fb.Dest > 65535 || (i == len(cfg.Fallbacks)-1 && (fb.Dest != 8081 || fb.Path != "")) {
			return false
		}
	}
	return true
}

func (s *Server) liveDispatcher(ctx context.Context) *core.InboundHandlerConfig {
	check, err := xray.Dial(s.xray.Addr()) // private Handler: Reconnect replaces the shared one
	if err != nil {
		return nil
	}
	defer check.Close()
	return firstLiveInbounds(ctx, check.Handler)[dispatcherTag]
}

// Check the address and VLESS fallback table independently of the transport's wire name.
func (s *Server) dispatcherMatches(ctx context.Context, ib store.Inbound) bool {
	got := s.liveDispatcher(ctx)
	var cfg conf.InboundDetourConfig
	if got == nil || json.Unmarshal([]byte(buildInboundJSON(ib)), &cfg) != nil {
		return false
	}
	want, err := cfg.Build()
	if err != nil || !proto.Equal(got.GetProxySettings(), want.GetProxySettings()) {
		return false
	}
	var live, expected proxyman.ReceiverConfig
	if proto.Unmarshal(got.GetReceiverSettings().GetValue(), &live) != nil || proto.Unmarshal(want.GetReceiverSettings().GetValue(), &expected) != nil {
		return false
	}
	stream := live.GetStreamSettings()
	switch stream.GetProtocolName() {
	case "tcp", "raw": // read-only identity check, never rewrite the wire config here
		return proto.Equal(live.Listen, expected.Listen) && proto.Equal(live.PortList, expected.PortList) &&
			stream.GetSecurityType() == expected.GetStreamSettings().GetSecurityType() && len(stream.GetTransportSettings()) == 0
	default:
		return false
	}
}

func (s *Server) dispatcherTLS() (*tls.Config, error) {
	dir := "/etc/letsencrypt/live/" + s.domain + "/"
	pair, err := tls.LoadX509KeyPair(dir+"fullchain.pem", dir+"privkey.pem")
	if err != nil || pair.Leaf == nil {
		return nil, errors.New("dispatcher: invalid TLS certificate or key")
	}
	roots := x509.NewCertPool()
	roots.AddCert(pair.Leaf)
	if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: s.domain}); err != nil {
		return nil, errors.New("dispatcher: invalid certificate for domain")
	}
	return &tls.Config{ServerName: s.domain, RootCAs: roots, NextProtos: []string{"http/1.1"}}, nil
}

func dispatcherProbe(ctx context.Context, config *tls.Config) error {
	d := tls.Dialer{Config: config}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp4", "127.0.0.1:9443")
	if err != nil {
		return err
	}
	defer c.Close()
	if c.(*tls.Conn).ConnectionState().NegotiatedProtocol != "http/1.1" {
		return errors.New("dispatcher: unexpected ALPN")
	}
	return nil
}

func (s *Server) syncDispatcher(ctx context.Context, old *store.Inbound, disp store.Inbound) error {
	if old != nil && !dispatcherSnapshot(*old, disp) {
		return errors.New("dispatcher: unknown snapshot")
	}
	if s.xray == nil {
		return errors.New("dispatcher: Xray unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	exists, err := s.xray.HasInboundTag(ctx, dispatcherTag)
	if err != nil {
		return err
	}
	config, err := s.dispatcherTLS()
	if err != nil {
		return err
	}
	if exists {
		if old == nil || !s.dispatcherMatches(ctx, *old) {
			return errors.New("dispatcher: unknown inbound")
		}
		if err := dispatcherProbe(ctx, config); err != nil {
			return fmt.Errorf("dispatcher: %w", err)
		}
		if *old == disp {
			return nil
		}
		err = s.xray.RemoveInbound(ctx, dispatcherTag)
	}
	var attempted bool
	if err == nil {
		attempted, err = s.addDispatcher(ctx, disp, config)
	}
	if err == nil && (old == nil || *old != disp) {
		err = s.store.UpsertInbound(disp)
	}
	if err == nil || (!exists && !attempted) {
		return err
	}
	// A failed RPC may already have taken effect. Check again with an independent deadline.
	restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if rollbackErr := s.rollbackDispatcher(restore, old, disp, config, exists, attempted); rollbackErr != nil {
		return errors.Join(err, fmt.Errorf("dispatcher rollback: %w", rollbackErr))
	}
	return err
}

func (s *Server) rollbackDispatcher(ctx context.Context, old *store.Inbound, disp store.Inbound, config *tls.Config, wasLive, attempted bool) error {
	exists, err := s.xray.HasInboundTag(ctx, dispatcherTag)
	if err != nil {
		return err
	}
	saved, err := s.store.GetInbound(dispatcherTag)
	if err != nil || (saved == nil) != (old == nil) || old != nil && *saved != *old {
		return errors.New("dispatcher: state changed")
	}
	if exists {
		if wasLive && s.dispatcherMatches(ctx, *old) {
			return dispatcherProbe(ctx, config)
		}
		if !attempted || !xray.InboundMatches(s.liveDispatcher(ctx), []byte(buildInboundJSON(disp))) {
			return errors.New("dispatcher: state changed")
		}
		if err := s.xray.RemoveInbound(ctx, dispatcherTag); err != nil {
			return err
		}
	}
	if !wasLive {
		return nil
	}
	_, err = s.addDispatcher(ctx, *old, config)
	return err
}

func (s *Server) addDispatcher(ctx context.Context, disp store.Inbound, config *tls.Config) (attempted bool, err error) {
	exists, err := s.xray.HasInboundTag(ctx, dispatcherTag)
	if err != nil {
		return false, err
	}
	if exists {
		return false, errors.New("dispatcher: tag occupied")
	}
	c, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp4", "127.0.0.1:9443")
	if err == nil {
		c.Close()
		return false, errors.New("dispatcher: port in use")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return false, err
	}
	if err := s.xray.AddInbound(ctx, buildInboundJSON(disp)); err != nil {
		return true, fmt.Errorf("dispatcher: %w", err)
	}
	if !s.xray.InboundExists(ctx, dispatcherTag) {
		return true, errors.New("dispatcher: tag unavailable after add")
	}
	return true, dispatcherProbe(ctx, config)
}

// patchRealityDestInConfig — правит dest vless-reality в config.json мастера (персист).
func (s *Server) patchRealityDestInConfig(dest string) {
	changed, err := s.patchRealityDestLocked(dest)
	if err != nil {
		s.store.AddEvent("masking", "error", "config.json не записан: "+err.Error(), "{}")
		return
	}
	if !changed {
		return
	}
	// BUG-фикс: раньше писали файл БЕЗ рестарта → xray крутил старый конфиг
	// (файл новее процесса). Теперь применяем сразу (вне masterConfigMu —
	// restart → SyncRulesNow → applyRoutingRules берёт тот же lock).
	s.restartXrayAndSync()
}

// patchRealityDestLocked — read-modify-write под masterConfigMu (R-06: прежде
// писалось мимо общего лока, затирая параллельные правки outbound'ов).
func (s *Server) patchRealityDestLocked(dest string) (bool, error) {
	balancer.LockMasterConfig()
	defer balancer.UnlockMasterConfig()
	data, err := os.ReadFile(masterConfigPath)
	if err != nil {
		return false, err
	}
	var cfg map[string]any
	if unmarshalJSONLogged(data, &cfg) != nil {
		return false, nil
	}
	inbounds, _ := cfg["inbounds"].([]any)
	changed := false
	for _, raw := range inbounds {
		ib, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if tag, _ := ib["tag"].(string); tag != "vless-reality" {
			continue
		}
		st, _ := ib["streamSettings"].(map[string]any)
		rs, _ := st["realitySettings"].(map[string]any)
		if rs != nil {
			rs["dest"] = dest
			changed = true
		}
	}
	if !changed {
		return false, nil
	}
	s.rebuildConfigClients(cfg)
	out := marshalJSONIndentLogged(cfg)
	// ЕДИНАЯ атомарная запись config.json мастера (temp→fsync→rename).
	if err := s.writeMasterConfigAtomic(out); err != nil {
		return false, err
	}
	return true, nil
}

// hideInbound — прячет inbound за 443: listen 127.0.0.1, public_port=443,
// security=tls (клиентский TLS терминирует dispatcher), серверный stream без tls
// (dispatcher уже расшифровал — внутренний inbound принимает plaintext ws/grpc/xhttp).
func (s *Server) hideInbound(r *http.Request, ib *store.Inbound) error {
	var stream map[string]any
	unmarshalJSONLogged([]byte(ib.Stream), &stream)
	// сохраним sni для подписки в tlsSettings.serverName, но сам inbound — plaintext за dispatcher
	sni := s.domain
	if ts, ok := stream["tlsSettings"].(map[string]any); ok {
		if sn, _ := ts["serverName"].(string); sn != "" {
			sni = sn
		}
	}
	// внутренний inbound: security none (TLS уже снят dispatcher'ом)
	newStream := map[string]any{"network": ib.Network}
	for _, k := range []string{"wsSettings", "grpcSettings", "xhttpSettings"} {
		if v, ok := stream[k]; ok {
			newStream[k] = v
		}
	}
	// для подписки: клиент видит tls+sni (сохраняем в settings служебно)
	var settings map[string]any
	unmarshalJSONLogged([]byte(ib.Settings), &settings)
	if settings == nil {
		settings = map[string]any{}
	}
	settings["subSni"] = sni
	settings["subTls"] = true
	sj := marshalJSONLogged(settings)
	stj := marshalJSONLogged(newStream)
	ib.Listen = "127.0.0.1"
	ib.Hidden = true
	ib.PublicPort = publicTLS443
	ib.Settings = string(sj)
	ib.Stream = string(stj)
	if s.xray != nil {
		_ = s.xray.RemoveInbound(r.Context(), ib.Tag)
		if err := s.xray.AddInbound(r.Context(), buildInboundJSON(*ib)); err != nil {
			return err
		}
		// клиенты заново (inbound пересоздан)
		s.addClientsToInbound(r, *ib)
	}
	if err := s.store.UpsertInbound(*ib); err != nil {
		return err
	}
	return s.ensureDispatcher(r)
}

// applyDefaultMasking — идемпотентно прячет все hideable inbound за 443.
// Вызывается при старте (RestoreInbounds) и после создания протокола.
func (s *Server) applyDefaultMasking(r *http.Request) {
	ibs, _ := s.store.AllInbounds()
	changed := false
	for _, ib := range ibs {
		if !ib.Enabled || ib.Hidden || ib.Tag == dispatcherTag || ib.Tag == "vless-reality" {
			continue
		}
		if hideable(ib.Protocol, ib.Network) {
			if err := s.hideInbound(r, &ib); err != nil {
				s.store.AddEvent("masking", "warn", fmt.Sprintf("скрыть %s за 443: %v", ib.Tag, err), "{}")
				continue
			}
			s.store.AddEvent("masking", "ok", fmt.Sprintf("%s спрятан за 443 (внутренний :%d)", ib.Tag, ib.Port), "{}")
			changed = true
		}
	}
	if changed {
		s.syncFirewall()
	}
	// dispatcher всегда актуален (fallback-порты/дефолт могли измениться даже без новых hidden)
	bgReq2, _ := http.NewRequestWithContext(context.Background(), "GET", "/", nil)
	if err := s.ensureDispatcher(bgReq2); err != nil {
		s.store.AddEvent("masking", "warn", "dispatcher: "+err.Error(), "{}")
	}
}

// sanitizeHiddenStream — hidden-inbound за dispatcher принимает PLAINTEXT
// (TLS уже снят dispatcher'ом, как в hideInbound). УРОК (аудит #6): старые
// записи несли tlsSettings с пустым serverName → cert-путь live//fullchain →
// AddInbound падал, ws-ссылка подписки была мёртвой. Убираем security/tlsSettings,
// сохраняем transport-settings; sni для подписки — в settings.subSni.
// true = были изменения.
func sanitizeHiddenStream(ib *store.Inbound) bool {
	var stream map[string]any
	unmarshalJSONLogged([]byte(ib.Stream), &stream)
	if stream == nil {
		return false
	}
	_, hasTLS := stream["tlsSettings"]
	sec, _ := stream["security"].(string)
	if !hasTLS && (sec == "" || sec == "none") {
		return false // уже plaintext
	}
	// сохраним sni для подписки (если ещё не сохранён)
	var settings map[string]any
	unmarshalJSONLogged([]byte(ib.Settings), &settings)
	if settings == nil {
		settings = map[string]any{}
	}
	if sni, _ := settings["subSni"].(string); sni == "" {
		sni := ""
		if ts, ok := stream["tlsSettings"].(map[string]any); ok {
			sni, _ = ts["serverName"].(string)
		}
		if sni != "" {
			settings["subSni"] = sni
			settings["subTls"] = true
			sj := marshalJSONLogged(settings)
			ib.Settings = string(sj)
		}
	}
	newStream := map[string]any{"network": ib.Network}
	for _, k := range []string{"wsSettings", "grpcSettings", "xhttpSettings"} {
		if v, ok := stream[k]; ok {
			newStream[k] = v
		}
	}
	stj := marshalJSONLogged(newStream)
	ib.Stream = string(stj)
	return true
}

// guardHiddenEdit — запрет менять порт/скрытие hidden-протокола (условие владельца:
// маскировка по умолчанию БЕЗ возможности изменить).
func guardHiddenEdit(w http.ResponseWriter, ib *store.Inbound, newPort int) bool {
	if ib.Hidden && newPort != ib.Port {
		http.Error(w, "протокол спрятан за 443 — внутренний порт менять нельзя (маскировка по умолчанию)", http.StatusForbidden)
		return false
	}
	return true
}
