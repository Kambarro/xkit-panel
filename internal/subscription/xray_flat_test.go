package subscription

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/kambarro/xkit-panel/internal/routing"
)

func TestXrayJSONFlatProfiles(t *testing.T) {
	const vmID = "11111111-2222-3333-4444-555555555555"
	links := []string{
		afTestLink,
		vmessLink(vmID, "vm.example.com", 8443),
		"trojan://secret@tr.example.com:9443?type=grpc&serviceName=tunnel&sni=tls.example.com#TR",
		ssLink("aes-256-gcm", "pw", "clean.example.com", 8388),
		"hysteria2://authpass@hy.example.com:4443?sni=hy.example.com&obfs=salamander&obfs-password=mask#HY",
	}
	want := []struct {
		protocol, tag, network string
		settings               map[string]any
	}{
		{"vless", "XKIT", "tcp", map[string]any{"address": "master.example.com", "port": 443.0, "id": "b831381d-6324-4d53-ad4f-8cda48b30811", "flow": "xtls-rprx-vision", "encryption": "none"}},
		{"vmess", "vmess-test", "ws", map[string]any{"address": "vm.example.com", "port": 8443.0, "id": vmID, "alterId": 0.0, "security": "auto"}},
		{"trojan", "TR", "grpc", map[string]any{"address": "tr.example.com", "port": 9443.0, "password": "secret"}},
		{"shadowsocks", "ss-test", "tcp", map[string]any{"address": "clean.example.com", "port": 8388.0, "method": "aes-256-gcm", "password": "pw"}},
		{"hysteria", "HY", "hysteria", map[string]any{"address": "hy.example.com", "port": 4443.0, "version": 2.0}},
	}
	bin, assets := findXrayBinary(t), writeAFClientGeoSub(t)
	for name, raw := range map[string]string{
		"solo":                SoloXray(links, nil, true, routing.DefaultDNS()),
		"solo-profiles":       SoloXray(links, nil, false, routing.DefaultDNS()),
		"profiles":            XrayJSONProfiles(links, nil),
		"routing":             XrayJSONRouting(links, nil),
		"antifilter":          XrayJSONAntifilter(links, nil, afTestRules, ""),
		"antifilter-profiles": XrayJSONAntifilterProfiles(links, nil, afTestRules, ""),
	} {
		t.Run(name, func(t *testing.T) {
			var cfg struct {
				Outbounds []struct {
					Protocol, Tag  string
					Settings       map[string]any
					StreamSettings struct{ Network string }
				}
			}
			if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
				t.Fatal(err)
			}
			if len(cfg.Outbounds) < len(want) {
				t.Fatalf("missing profiles: %v", cfg.Outbounds)
			}
			for i, w := range want {
				got := cfg.Outbounds[i]
				if got.Protocol != w.protocol || got.Tag != w.tag || got.StreamSettings.Network != w.network || !reflect.DeepEqual(got.Settings, w.settings) {
					t.Errorf("%s: got %+v, want %+v", w.protocol, got, w)
				}
			}
			t.Run("config", func(t *testing.T) {
				if bin == "" {
					t.Skip("XKIT_XRAY_BIN not found")
				}
				if out, err := runTestSub(t, bin, raw, assets); err != nil {
					t.Fatalf("xray run -test: %v\n%s", err, out)
				}
			})
		})
	}
}

// Only the node uses 127.0.0.2. A direct connection must not pass as a working tunnel.
func TestXrayJSONFlatTraffic(t *testing.T) {
	bin := findXrayBinary(t)
	if bin == "" {
		t.Skip("XKIT_XRAY_BIN not found")
	}
	assets := writeAFClientGeoSub(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		fmt.Fprint(w, ip)
	}))
	defer target.Close()
	cert, key := testCertPEMSub(t)
	const id = "b831381d-6324-4d53-ad4f-8cda48b30811"
	for _, tc := range []struct{ proto, network, settings string }{
		{"vless", "tcp", `{"clients":[{"id":"` + id + `","flow":"xtls-rprx-vision"}],"decryption":"none"}`},
		{"vmess", "ws", `{"clients":[{"id":"` + id + `"}]}`},
		{"trojan", "tcp", `{"clients":[{"password":"` + id + `"}]}`},
		{"shadowsocks", "tcp", `{"method":"2022-blake3-aes-128-gcm","password":"` + base64.StdEncoding.EncodeToString([]byte("0123456789abcdef")) + `"}`},
		{"hysteria", "hysteria", `{"version":2,"clients":[{"auth":"` + id + `"}]}`},
	} {
		t.Run(tc.proto, func(t *testing.T) {
			var port int
			if tc.proto == "hysteria" {
				udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				port = udp.LocalAddr().(*net.UDPAddr).Port
				udp.Close()
			} else {
				port = freePortSub(t)
			}
			stream := map[string]any{"network": tc.network}
			if tc.proto != "shadowsocks" {
				tls := map[string]any{"serverName": "test.local", "certificates": []any{map[string]any{"certificate": []string{cert}, "key": []string{key}}}}
				stream["security"], stream["tlsSettings"] = "tls", tls
				switch tc.network {
				case "ws":
					stream["wsSettings"] = map[string]any{"path": "/vmess"}
				case "hysteria":
					tls["alpn"] = []string{"h3"}
					stream["hysteriaSettings"] = map[string]any{"version": 2}
					stream["finalmask"] = map[string]any{"udp": []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": "mask"}}}}
				}
			}
			security, _ := stream["security"].(string)
			spec := ParseInboundSpec("node", tc.proto, port, tc.network, security, tc.settings, jsonMarshal(stream))
			link := LinkForInbound(spec, id, "client@example.com", "test", "127.0.0.1")
			raw := XrayJSONProfiles([]string{link}, []map[string]any{{"type": "field", "ip": []string{"127.0.0.1/32"}, "outboundTag": routing.XrayProxyTag}})
			if out, err := runTestSub(t, bin, raw, assets); err != nil {
				t.Fatalf("xray run -test: %v\n%s", err, out)
			}
			server := fmt.Sprintf(`{
				"inbounds":[{"tag":"node","listen":"127.0.0.1","port":%d,"protocol":%q,"settings":%s,"streamSettings":%s}],
				"outbounds":[{"protocol":"freedom","sendThrough":"127.0.0.2","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"]}]}}]
			}`, port, tc.proto, tc.settings, jsonMarshal(stream))
			node := startClientSubAsset(t, bin, server, assets)
			if tc.proto != "hysteria" {
				waitTCPSub(t, port)
			}
			var cfg map[string]any
			if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
				t.Fatal(err)
			}
			// Add the test CA for this node; keep SNI and verification enabled.
			if security == "tls" {
				stream := cfg["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)
				stream["tlsSettings"].(map[string]any)["certificates"] = []any{map[string]any{"certificate": []string{cert}, "usage": "verify"}}
			}
			socks := freePortSub(t)
			cfg["inbounds"].([]any)[0].(map[string]any)["port"] = socks
			client := startClientSubAsset(t, bin, jsonMarshal(cfg), assets)
			waitTCPSub(t, socks)
			code, body, err := socksGETSub(fmt.Sprintf("127.0.0.1:%d", socks), target.URL, 6*time.Second)
			if err != nil || code != 200 || body != "127.0.0.2" {
				t.Fatalf("code=%d source=%q err=%v\nclient: %s\nnode: %s", code, body, err, client.log(), node.log())
			}
		})
	}
}
