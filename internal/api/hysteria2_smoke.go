package api

// hy2 smoke (аудит #2c): реальная auth-проверка hysteria2-inbound, не «порт слушает».
// Порт UDP может быть открыт, но inbound без users отвечает auth 404 на ЛЮБОЙ auth
// (живой случай аудита). Проба повторяет handshake xray-клиента: QUIC + HTTP/3
// POST https://hysteria/auth с заголовком Hysteria-Auth; 233 = auth OK, 404 = users
// нет/неверный auth. salamander-обфускация из finalmask.udp[] применяется к пакетам.

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/salamander"

	"github.com/kambarro/xkit-panel/internal/xray"
	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
	"google.golang.org/protobuf/proto"
	"maps"
	"slices"
)

// hy2AuthProbe — реальная auth-проба hy2-inbound. Возвращает HTTP-код ответа
// (233 = auth принят, 404 = нет users/неверный auth) или ошибку сети/QUIC.
func hy2AuthProbe(ctx context.Context, host string, port int, sni, auth, obfsPass string) (int, error) {
	if sni == "" {
		sni = host
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return 0, fmt.Errorf("resolve: %w", err)
	}
	var masks []internet.UDPMask
	if obfsPass != "" {
		masks = []internet.UDPMask{&salamander.Config{Password: obfsPass}}
	}
	// Как в клиенте Xray: DialUDP открывает сокет и адаптирует буферы Salamander для QUIC.
	fm := internet.NewFinalMask(nil, masks, nil)
	conn, err := fm.DialUDP(ctx, xnet.DestinationFromAddr(udpAddr))
	if err != nil {
		return 0, fmt.Errorf("udp dial: %w", err)
	}
	defer conn.Close()
	pktConn, remote := internet.PacketConnFromConn(conn)
	tlsCfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // смоук: проверяем AUTH, не валидность серта (LE может быть не выпущен)
		NextProtos:         []string{"h3"},
		MinVersion:         tls.VersionTLS13,
	}
	quicCfg := &quic.Config{
		EnableDatagrams:         true,
		MaxIdleTimeout:          10 * time.Second,
		HandshakeIdleTimeout:    8 * time.Second,
		DisablePathMTUDiscovery: true,
	}
	rt := &http3.Transport{
		TLSClientConfig: tlsCfg,
		QUICConfig:      quicCfg,
		EnableDatagrams: true,
		Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			return quic.DialEarly(ctx, pktConn, remote, tc, qc)
		},
	}
	defer rt.Close()
	req := &http.Request{
		Method: http.MethodPost,
		URL:    &url.URL{Scheme: "https", Host: "hysteria", Path: "/auth"},
		Header: http.Header{
			"Hysteria-Auth":    []string{auth},
			"Hysteria-CC-RX":   []string{"0"},
			"Hysteria-Padding": []string{strings.Repeat("x", 256)},
		},
		Host: "hysteria",
	}
	resp, err := rt.RoundTrip(req.WithContext(ctx))
	if err != nil {
		return 0, fmt.Errorf("quic/http3: %w", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

// doctorHy2Smoke — проверка всех включённых hy2-inbound: users в БД + реальная
// auth-проба с auth первого разрешённого клиента. 233 = OK; 404 = inbound мёртв.
func (s *Server) doctorHy2Smoke() []DoctorCheck {
	var checks []DoctorCheck
	ibs, err := s.store.AllInbounds()
	if err != nil {
		return []DoctorCheck{{ID: "hy2", Name: "Hysteria2", Status: "unknown", Detail: "Не удалось прочитать список входов"}}
	}
	for _, ib := range ibs {
		if !ib.Enabled || (ib.Protocol != "hysteria2" && ib.Protocol != "hysteria") {
			continue
		}
		id := "hy2_" + ib.Tag
		name := "Hysteria2 " + ib.Tag
		var settings, stream map[string]any
		unmarshalJSONLogged([]byte(ib.Settings), &settings)
		unmarshalJSONLogged([]byte(ib.Stream), &stream)
		users := map[string]map[string]string{ib.Tag: {}}
		if !s.fleetReadAccess(context.Background(), users) {
			checks = append(checks, DoctorCheck{ID: id, Name: name, Status: "unknown", Detail: "Не удалось прочитать доступ клиентов"})
			continue
		}
		if len(users[ib.Tag]) == 0 {
			checks = append(checks, DoctorCheck{ID: id, Name: name, Status: "info", Detail: "Нет клиентов с доступом"})
			continue
		}
		email := slices.Sorted(maps.Keys(users[ib.Tag]))[0]
		auth := users[ib.Tag][email]
		if settings["version"] != float64(2) || !fleetHy2AuthReady(ib.Settings, users[ib.Tag]) {
			checks = append(checks, DoctorCheck{ID: id, Name: name, Status: "error", Detail: "Проверьте настройки и доступ клиентов", Fixable: true, FixLabel: "Восстановить"})
			continue
		}
		sni := ""
		if ts, ok := stream["tlsSettings"].(map[string]any); ok {
			sni, _ = ts["serverName"].(string)
		}
		obfs := hy2ObfsPassword(stream)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		code, err := hy2AuthProbe(ctx, "127.0.0.1", ib.Port, sni, auth, obfs)
		cancel()
		switch {
		case err != nil:
			checks = append(checks, DoctorCheck{ID: id, Name: name, Status: "error",
				Detail: "проба не прошла: " + err.Error(), Fixable: true, FixLabel: "Починить"})
		case code == 233:
			checks = append(checks, DoctorCheck{ID: id, Name: name, Status: "ok",
				Detail: "Доступ подтверждён (233)", Fixable: false})
		case code == 404:
			checks = append(checks, DoctorCheck{ID: id, Name: name, Status: "error",
				Detail: "auth 404 — в inbound нет users (мёртвый inbound)", Fixable: true, FixLabel: "Починить"})
		default:
			checks = append(checks, DoctorCheck{ID: id, Name: name, Status: "warn",
				Detail: fmt.Sprintf("неожиданный ответ %d", code), Fixable: false})
		}
	}
	return checks
}

// hy2ObfsPassword — пароль salamander из stream.finalmask.udp[].
func hy2ObfsPassword(stream map[string]any) string {
	fm, ok := stream["finalmask"].(map[string]any)
	if !ok {
		return ""
	}
	udps, ok := fm["udp"].([]any)
	if !ok {
		return ""
	}
	for _, u := range udps {
		um, ok := u.(map[string]any)
		if !ok {
			continue
		}
		if um["type"] == "salamander" {
			if st, ok := um["settings"].(map[string]any); ok {
				if p, _ := st["password"].(string); p != "" {
					return p
				}
			}
		}
	}
	return ""
}

// Keep the exact live handler until authentication and the saved policy agree.
func (s *Server) fixHysteria2(tag string) (result error) {
	// Never queue a writer: toggle and restore can call the shared sync path.
	if !s.inboundRepair.TryLock() {
		return fmt.Errorf("уже идёт изменение протоколов")
	}
	defer s.inboundRepair.Unlock()
	fail := fmt.Errorf("доступ Hysteria2 не подтверждён")
	ib, err := s.store.GetInbound(tag)
	if err != nil || ib == nil || !ib.Enabled || s.xray == nil || (ib.Protocol != "hysteria2" && ib.Protocol != "hysteria") {
		return fail
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	users := map[string]map[string]string{tag: {}}
	if !s.fleetReadAccess(ctx, users) || len(users[tag]) == 0 {
		return fail
	}
	next := *ib
	var cfg, stream map[string]any
	if unmarshalJSONLogged([]byte(next.Settings), &cfg) != nil || cfg == nil || unmarshalJSONLogged([]byte(next.Stream), &stream) != nil || stream == nil || stream["security"] != "tls" {
		return fail
	}
	// Match syncHysteria2Access order: repeated protobuf clients are order-sensitive.
	enabled, err := s.store.EnabledClients()
	if err != nil {
		return fail
	}
	var clients []hy2User
	for _, cl := range enabled {
		if uuid, ok := users[tag][cl.Email]; ok && uuid == cl.UUID {
			clients = append(clients, hy2User{cl.Email, uuid})
		}
	}
	if len(clients) != len(users[tag]) {
		return fail
	}
	cfg["clients"] = hysteria2Clients(clients)
	next.Settings = string(marshalJSONLogged(cfg))
	normalizeHysteria2(&next, s.domain)
	data := buildInboundJSONProto(next, "hysteria")
	conn, err := xray.Dial(s.xray.Addr())
	if err != nil {
		return fail
	}
	defer conn.Close()
	h := conn.Handler
	live := firstLiveInbounds(ctx, h)
	if live == nil {
		return fail
	}
	old := live[tag]
	// A previous apply may have succeeded in Xray but failed to save settings.
	current := xray.InboundMatches(old, []byte(data))
	if old != nil && !current && !xray.InboundMatches(old, []byte(buildInboundJSONProto(*ib, "hysteria"))) {
		return fail
	}
	if !current || !conn.HasInboundAccounts(ctx, tag, ib.Protocol, "", users[tag]) {
		// Validate before touching a working listener.
		if _, err := xray.LoadInboundConfigForTest(data); err != nil {
			return fail
		}
		if fresh, e := s.store.GetInbound(tag); e != nil || fresh == nil || *fresh != *ib {
			return fail
		}
		defer func() {
			if result == nil {
				return
			}
			undo, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			now := firstLiveInbounds(undo, h)
			if now == nil {
				result = fmt.Errorf("откат Hysteria2 не подтверждён")
				return
			}
			// A deleted or disabled row supersedes both our new and old handler.
			fresh, readErr := s.store.GetInbound(tag)
			if readErr != nil {
				result = fmt.Errorf("не удалось подтвердить состояние входа Hysteria2")
				return
			}
			if fresh == nil || !fresh.Enabled {
				if now[tag] != nil && (proto.Equal(now[tag], old) || xray.InboundMatches(now[tag], []byte(data))) {
					if err := conn.RemoveInbound(undo, tag); err != nil {
						result = fmt.Errorf("закрытие Hysteria2 не подтверждено")
					}
				}
				return
			}
			if *fresh != *ib || proto.Equal(now[tag], old) {
				return
			}
			if now[tag] != nil && (!xray.InboundMatches(now[tag], []byte(data)) || conn.RemoveInbound(undo, tag) != nil) {
				result = fmt.Errorf("откат Hysteria2 не подтверждён")
				return
			}
			if old != nil {
				if _, e := h.AddInbound(undo, &proxycmd.AddInboundRequest{Inbound: old}); e != nil || !proto.Equal(firstLiveInbounds(undo, h)[tag], old) {
					result = fmt.Errorf("откат Hysteria2 не подтверждён")
				}
			}
		}()
		if old != nil && conn.RemoveInbound(ctx, tag) != nil {
			return fail
		}
		if conn.AddInbound(ctx, data) != nil {
			return fail
		}
	}
	tls, _ := stream["tlsSettings"].(map[string]any)
	sni, _ := tls["serverName"].(string)
	code, e := hy2AuthProbe(ctx, "127.0.0.1", ib.Port, sni, clients[0].UUID, hy2ObfsPassword(stream))
	if e != nil || code != 233 || !conn.HasInboundAccounts(ctx, tag, ib.Protocol, "", users[tag]) {
		return fail
	}
	freshUsers := map[string]map[string]string{tag: {}}
	if !s.fleetReadAccess(ctx, freshUsers) || !maps.Equal(users[tag], freshUsers[tag]) {
		return fail
	}
	res, e := s.store.DB().ExecContext(ctx, `UPDATE inbounds SET settings=?,stream=? WHERE tag=? AND enabled=1 AND settings=? AND stream=? AND port=? AND protocol=? AND listen=?`, next.Settings, next.Stream, tag, ib.Settings, ib.Stream, ib.Port, ib.Protocol, ib.Listen)
	if e != nil {
		return fail
	}
	n, e := res.RowsAffected()
	if e != nil || n != 1 {
		return fail
	}
	return nil
}
