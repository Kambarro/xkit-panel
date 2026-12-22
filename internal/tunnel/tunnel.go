// Package tunnel — конфиги каскадного туннеля мастер→нода на разных транспортах.
// УРОК (исследование Xray 26.x): не ограничены 3X-UI — любой транспорт.
// xhttp+reality (приоритет, лучший анти-DPI), ws/grpc/httpupgrade+tls, hysteria2 (UDP brutal), tcp+reality.
// ВАЖНО: flow=xtls-rprx-vision только tcp+reality/tls; h2/h3/quic транспорты УДАЛЕНЫ в 26.x.
// УРОК (эмпирическая проба): транспорт проверяется реальным подключением, не «по коду».
package tunnel

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// Transport — тип каскадного туннеля.
type Transport string

const (
	TCPReality   Transport = "tcp-reality"   // дефолт (проверен E2E на MSKtest)
	XHTTPReality Transport = "xhttp-reality" // приоритет: лучший анти-DPI (H1/H2/H3 multiplex)
	WSTLS        Transport = "ws-tls"
	GRPCTLS      Transport = "grpc-tls"
	Hysteria2    Transport = "hysteria2" // UDP, нативный, brutal congestion
)

// Old nodes without a verified site must retain their original endpoints.
const (
	nodeRealityDest = "1.1.1.1:443"
	nodeRealitySNI  = "cloudflare-dns.com"
)

// Params — параметры туннеля (генерируются при provision ноды).
type Params struct {
	Transport      Transport
	Host           string // адрес ноды (IP или домен)
	ExplicitFamily bool   `json:"-"` // Учитывать семейство IP-адреса Host только при расчёте MSS.
	Port           int
	UUID           string // tunnel uuid (общий для каскада)
	PublicKey      string // REALITY pub (для *-reality)
	PrivateKey     string // REALITY priv (нода inbound)
	ShortID        string
	SNI            string // REALITY serverName / TLS SNI
	SiteName       string // Verified node site; independent of the selected transport IP.
	LegacySNI      bool   // During migration keep the working master's serverName.
	TLSCert        string // путь к серту на ноде (для *-tls)
	TLSKey         string
	Hy2Pass        string // hysteria2 auth password
	Hy2Obfs        string // hysteria2 salamander obfs password (опц.)
	MTU            int    // MTU туннеля (0 = не задавать sockopt). Для TCP-транспортов
	// применяется как tcpMaxSeg = MTU за вычетом заголовков IP и TCP (Xray SocketConfig не имеет поля `mtu`;
	// `mtu` существует только для KCP/mKCP, которого каскад не использует).
	// Hysteria2 — UDP: pinned HysteriaConfig не имеет udpMTU, поэтому MTU не
	// применяется (см. MTUSupported). НЕ пишем проигнорированное ядром поле.
	Path        string // ws/xhttp path ("" → /tunnel)
	ServiceName string // grpc serviceName ("" → tunnel)
}

// Внешнее семейство туннеля не определяет DNS или адрес выхода клиентов.
// Для доменных имён сохраняем прежний расчёт, пока адрес не выбран явно.
func (p Params) TCPHeaderSize() int {
	if ip, err := netip.ParseAddr(p.Host); p.ExplicitFamily && err == nil && ip.Unmap().Is6() {
		return 60
	}
	return 40
}

func (p Params) TCPMSS() int { return p.tcpMSS() }
func (p Params) tcpMSS() int {
	headers := p.TCPHeaderSize()
	if p.MTU <= headers {
		return 0
	}
	return p.MTU - headers
}

// MTUSupported сообщает, может ли транспорт применить MTU через конфиг Xray.
// Hysteria2 — UDP; pinned HysteriaConfig (version/auth/udpIdleTimeout/masquerade)
// поля udpMTU не имеет, поэтому ссылочный MTU форсировать некуда.
func (t Transport) MTUSupported() bool {
	return t != Hysteria2
}

// MTUSupported — то же для набора параметров транспорта.
func (p Params) MTUSupported() bool {
	return p.Transport.MTUSupported()
}

func (p Params) path() string {
	if p.Path != "" {
		return p.Path
	}
	return "/tunnel"
}
func (p Params) svc() string {
	if p.ServiceName != "" {
		return p.ServiceName
	}
	return "tunnel"
}

// PortProtocol — протокол рабочего порта; AWG обслуживается агентом, не Xray.
func (t Transport) PortProtocol() string {
	switch t {
	case TCPReality, XHTTPReality, WSTLS, GRPCTLS:
		return "tcp"
	case Hysteria2, "awg":
		return "udp"
	default:
		return ""
	}
}

// A local site can share the outer TCP socket only if its TLS backend is separate.
func (p Params) realitySite() (dest, sni string, names []string) {
	if p.SiteName == "" {
		return nodeRealityDest, nodeRealitySNI, []string{nodeRealitySNI}
	}
	dest = "127.0.0.1:443"
	if p.Port == 443 {
		dest = "127.0.0.1:8443"
	}
	if p.LegacySNI {
		return dest, nodeRealitySNI, []string{nodeRealitySNI, p.SiteName}
	}
	return dest, p.SiteName, []string{p.SiteName}
}

// NodeInbound — JSON inbound ноды (что слушает нода для туннеля мастера).
// В Linux pinned Xray 26.11.9 слушает 0.0.0.0 как dual-stack (v6only:0)
// для TCP и UDP при доступном IPv6. Второй inbound на :: конфликтует с ним.
func (p Params) NodeInbound() (map[string]any, error) {
	base := map[string]any{
		"tag": "vless-tunnel", "listen": "0.0.0.0", "port": p.Port,
	}
	switch p.Transport {
	case TCPReality, XHTTPReality:
		network := "tcp"
		dest, _, names := p.realitySite()
		stream := map[string]any{"network": network, "security": "reality",
			"realitySettings": map[string]any{"show": false, "dest": dest, "xver": 0,
				"serverNames": names, "privateKey": p.PrivateKey, "shortIds": []string{p.ShortID}}}
		if p.Transport == XHTTPReality {
			stream["network"] = "xhttp"
			stream["xhttpSettings"] = map[string]any{"path": p.path(), "mode": "auto"}
		}
		base["protocol"] = "vless"
		base["settings"] = map[string]any{"clients": []any{map[string]any{"id": p.UUID, "email": "master-tunnel"}}, "decryption": "none"}
		base["streamSettings"] = stream
	case WSTLS, GRPCTLS:
		network := "ws"
		if p.Transport == GRPCTLS {
			network = "grpc"
		}
		stream := map[string]any{"network": network, "security": "tls",
			"tlsSettings": map[string]any{"certificates": []any{map[string]any{"certificateFile": p.TLSCert, "keyFile": p.TLSKey}}}}
		if network == "ws" {
			stream["wsSettings"] = map[string]any{"path": p.path()}
		} else {
			stream["grpcSettings"] = map[string]any{"serviceName": p.svc()}
		}
		base["protocol"] = "vless"
		base["settings"] = map[string]any{"clients": []any{map[string]any{"id": p.UUID, "email": "master-tunnel"}}, "decryption": "none"}
		base["streamSettings"] = stream
	case Hysteria2:
		// нативный hysteria2 inbound Xray 26.x (UDP, auth password, salamander опц.)
		// УРОК (live-исследование): obfs НЕ в hysteriaSettings.obfs (молча игнорируется!) —
		// правильно: streamSettings.finalmask.udp[] (salamander mask).
		base["protocol"] = "hysteria"
		base["settings"] = map[string]any{"version": 2, "clients": []any{map[string]any{"auth": p.Hy2Pass, "email": "master-tunnel"}}}
		stream := map[string]any{"network": "hysteria", "security": "tls",
			"tlsSettings":      map[string]any{"certificates": []any{map[string]any{"certificateFile": p.TLSCert, "keyFile": p.TLSKey}}, "alpn": []string{"h3"}},
			"hysteriaSettings": map[string]any{"version": 2}}
		// A-01: pinned HysteriaConfig не имеет поля udpMTU — не пишем его
		// (ядро молча игнорировало бы, а readback ложно подтверждал успех).
		if p.Hy2Obfs != "" {
			// salamander obfs через finalmask.udp (УРОК: порядок [salamander, udphop])
			stream["finalmask"] = map[string]any{"udp": []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": p.Hy2Obfs}}}}
		}
		base["streamSettings"] = stream
	default:
		return nil, fmt.Errorf("неизвестный транспорт: %s", p.Transport)
	}
	// TCP-транспорты применяют MTU через tcpMaxSeg.
	// sockopt.mtu у SocketConfig отсутствует — ядро его игнорирует.
	// Hysteria2 (UDP) сюда не доходит: tcpMaxSeg к UDP неприменим.
	if p.MTUSupported() {
		if mss := p.tcpMSS(); mss > 0 {
			base["streamSettings"].(map[string]any)["sockopt"] = map[string]any{"tcpMaxSeg": mss}
		}
	}
	return base, nil
}

// MasterOutbound — JSON outbound мастера (как мастер подключается к ноде).
func (p Params) MasterOutbound(tag string) (map[string]any, error) {
	ob := map[string]any{"tag": tag}
	switch p.Transport {
	case TCPReality, XHTTPReality:
		network := "tcp"
		_, sni, _ := p.realitySite()
		stream := map[string]any{"network": network, "security": "reality",
			"realitySettings": map[string]any{"show": false, "fingerprint": "firefox", "serverName": sni, "publicKey": p.PublicKey, "shortId": p.ShortID}}
		if p.Transport == XHTTPReality {
			stream["network"] = "xhttp"
			stream["xhttpSettings"] = map[string]any{"path": p.path(), "mode": "auto"}
		}
		ob["streamSettings"] = stream
	case WSTLS, GRPCTLS:
		network := "ws"
		if p.Transport == GRPCTLS {
			network = "grpc"
		}
		stream := map[string]any{"network": network, "security": "tls",
			"tlsSettings": map[string]any{"serverName": p.SNI, "fingerprint": "firefox"}}
		if network == "ws" {
			stream["wsSettings"] = map[string]any{"path": p.path()}
		} else {
			stream["grpcSettings"] = map[string]any{"serviceName": p.svc()}
		}
		ob["streamSettings"] = stream
	case Hysteria2:
		// УРОК (live-исследование): auth НЕ в settings.auth (игнорируется → 404!) —
		// правильно: settings{version,address,port} + streamSettings.hysteriaSettings.auth.
		ob["protocol"] = "hysteria"
		ob["settings"] = map[string]any{"version": 2, "address": p.Host, "port": p.Port}
		stream := map[string]any{"network": "hysteria", "security": "tls",
			"tlsSettings":      map[string]any{"serverName": p.SNI, "alpn": []string{"h3"}, "fingerprint": "firefox"},
			"hysteriaSettings": map[string]any{"version": 2, "auth": p.Hy2Pass}}
		// A-01: udpMTU не существует в pinned HysteriaConfig — не пишем.
		if p.Hy2Obfs != "" {
			stream["finalmask"] = map[string]any{"udp": []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": p.Hy2Obfs}}}}
		}
		ob["streamSettings"] = stream
	default:
		return nil, fmt.Errorf("неизвестный транспорт: %s", p.Transport)
	}
	if p.Transport != Hysteria2 {
		ob["protocol"] = "vless"
		ob["settings"] = map[string]any{"address": p.Host, "port": p.Port, "id": p.UUID, "encryption": "none", "flow": ""}
	}
	// A-01: TCP-транспорты → tcpMaxSeg. Hysteria2 (UDP) сюда не доходит.
	if p.MTUSupported() {
		if mss := p.tcpMSS(); mss > 0 {
			ob["streamSettings"].(map[string]any)["sockopt"] = map[string]any{"tcpMaxSeg": mss}
		}
	}
	return ob, nil
}

// NodeInboundJSON — готовый JSON inbound ноды.
func (p Params) NodeInboundJSON() (string, error) {
	ib, err := p.NodeInbound()
	if err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(ib, "", "  ")
	return string(b), err
}

// ReadMasterOutbound returns a private, flat copy, or (nil, nil) if the tag is absent.
// JSON v2 rejects duplicate object keys before they can hide a second endpoint.
func ReadMasterOutbound(raw []byte, tag string) (map[string]any, error) {
	invalid := fmt.Errorf("неоднозначный или неизвестный исходящий туннель %q", tag)
	var cfg map[string]any
	if tag == "" || jsonv2.Unmarshal(raw, &cfg) != nil || !exactFields(cfg, "outbounds") {
		return nil, invalid
	}
	items, ok := cfg["outbounds"].([]any)
	if !ok {
		return nil, invalid
	}
	var found map[string]any
	for _, item := range items {
		ob, _ := item.(map[string]any)
		if ob == nil || !exactFields(ob, "tag") {
			return nil, invalid
		}
		if ob["tag"] != tag {
			continue
		}
		if found != nil {
			return nil, invalid
		}
		found = FlatOutbound(ob)
		if found == nil {
			return nil, invalid
		}
	}
	return found, nil
}

// Xray matches JSON keys case-insensitively. Never let a second spelling
// override the checked protocol, transport or proxy after serialization.
func exactFields(m map[string]any, names ...string) bool {
	for key := range m {
		for _, name := range names {
			if key != name && strings.EqualFold(key, name) {
				return false
			}
		}
	}
	return true
}

func onlyFields(m map[string]any, names ...string) bool {
	for key := range m {
		if !slices.Contains(names, key) {
			return false
		}
	}
	return true
}

func validUint16(v any) bool {
	switch n := v.(type) {
	case int:
		return n > 0 && n <= 65535
	case float64:
		return n > 0 && n <= 65535 && float64(int(n)) == n
	}
	return false
}

func singleObject(value any) map[string]any {
	items, _ := value.([]any)
	if len(items) != 1 {
		return nil
	}
	m, _ := items[0].(map[string]any)
	return m
}

// FlatOutbound accepts only the single-hop settings used by XKIT. It never
// edits the input; streamSettings and other unchanged fields are shared.
func FlatOutbound(ob map[string]any) map[string]any {
	st, _ := ob["streamSettings"].(map[string]any)
	sock, _ := st["sockopt"].(map[string]any)
	grpc, _ := st["grpcSettings"].(map[string]any)
	tls, _ := st["tlsSettings"].(map[string]any)
	if !onlyFields(ob, "tag", "protocol", "settings", "streamSettings") ||
		!exactFields(grpc, "serviceName") || !exactFields(tls, "serverName", "allowInsecure") ||
		!exactFields(st, "network", "security", "sockopt", "realitySettings", "xhttpSettings", "tlsSettings", "grpcSettings", "wsSettings", "hysteriaSettings") ||
		!exactFields(sock, "dialerProxy", "tcpMaxSeg") || sock["dialerProxy"] != nil || st["sockopt"] != nil && sock == nil {
		return nil
	}
	if mss, exists := sock["tcpMaxSeg"]; exists && !validUint16(mss) {
		return nil
	}
	ep, _ := ob["settings"].(map[string]any)
	switch ob["protocol"] {
	case "vless":
		switch st["network"] {
		case "tcp", "xhttp":
			if st["security"] != "reality" {
				return nil
			}
		case "ws", "grpc":
			if st["security"] != "tls" {
				return nil
			}
		default:
			return nil
		}
		if next, legacy := ep["vnext"]; legacy {
			server := singleObject(next)
			user := singleObject(server["users"])
			if len(ep) != 1 || len(server) != 3 || user == nil || !onlyFields(user, "id", "encryption", "flow") {
				return nil
			}
			ep = maps.Clone(user)
			ep["address"], ep["port"] = server["address"], server["port"]
		} else if !onlyFields(ep, "address", "port", "id", "encryption", "flow") {
			return nil
		}
		id, _ := ep["id"].(string)
		if id == "" || ep["encryption"] != "none" {
			return nil
		}
		if flow, exists := ep["flow"]; exists {
			if _, ok := flow.(string); !ok {
				return nil
			}
		}
	case "socks":
		if servers, legacy := ep["servers"]; legacy {
			if len(ep) != 1 {
				return nil
			}
			ep = singleObject(servers)
		}
		if len(ep) != 2 || ep["address"] != "127.0.0.1" || ob["streamSettings"] != nil {
			return nil
		}
	case "hysteria":
		if st["network"] != "hysteria" || st["security"] != "tls" || len(ep) != 3 || ep["version"] != 2 && ep["version"] != float64(2) {
			return nil
		}
	default:
		return nil
	}
	host, _ := ep["address"].(string)
	if host == "" || strings.TrimSpace(host) != host || !validUint16(ep["port"]) {
		return nil
	}
	flat := maps.Clone(ob)
	flat["settings"] = ep
	return flat
}
