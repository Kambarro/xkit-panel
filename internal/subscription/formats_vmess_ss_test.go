package subscription

// A-06 regression: встроенные VMess и Shadowsocks обязаны корректно
// парситься и сериализоваться во ВСЕ structured-форматах (Clash/sing-box/Xray).
// До фикса: SS server = "userinfo@host"; Clash/sing-box не имели веток VMess/SS.

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v2"
)

// ssLink строит SIP002 ss:// ссылку с base64 userinfo.
func ssLink(method, password, host string, port int) string {
	creds := method + ":" + password
	b64 := base64.RawURLEncoding.EncodeToString([]byte(creds))
	return "ss://" + b64 + "@" + host + ":" + itoa(port) + "#ss-test"
}

// vmessLink строит vmess:// (base64 JSON).
func vmessLink(uuid, host string, port int) string {
	cfg := map[string]any{
		"v": "2", "ps": "vmess-test", "add": host, "port": port,
		"id": uuid, "aid": "0", "net": "ws", "type": "none", "tls": "tls", "sni": host,
		"path": "/vmess",
	}
	b, _ := json.Marshal(cfg)
	return "vmess://" + base64.RawURLEncoding.EncodeToString(b)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	if n < 0 {
		return "-" + itoa(-n)
	}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// A-06: SS парсинг — server без userinfo, credentials корректны.
func TestSSParseServerWithoutUserinfo(t *testing.T) {
	p := ParseLink(ssLink("aes-256-gcm", "pass123", "ss.example.com", 8388))
	if p == nil {
		t.Fatal("ParseLink ss:// nil")
	}
	if p.Server != "ss.example.com" {
		t.Fatalf("SS server=%q want ss.example.com (A-06: был userinfo@host)", p.Server)
	}
	if p.Port != 8388 {
		t.Fatalf("SS port=%d want 8388", p.Port)
	}
	if p.Method != "aes-256-gcm" {
		t.Fatalf("SS method=%q want aes-256-gcm", p.Method)
	}
	if p.Password != "pass123" {
		t.Fatalf("SS password=%q want pass123", p.Password)
	}
}

// A-06: Clash YAML — VMess получает uuid/cipher, SS — cipher/password.
func TestClashVMessAndSSCredentials(t *testing.T) {
	out := ClashYAML([]string{
		vmessLink("11111111-2222-3333-4444-555555555555", "vm.example.com", 443),
		ssLink("aes-256-gcm", "secret", "ss.example.com", 8388),
	})
	// VMess
	if !strings.Contains(out, "uuid: 11111111-2222-3333-4444-555555555555") {
		t.Error("Clash VMess: uuid отсутствует (A-06)")
	}
	if !strings.Contains(out, "cipher: auto") {
		t.Error("Clash VMess: cipher отсутствует (A-06)")
	}
	// Shadowsocks
	if !strings.Contains(out, "cipher: aes-256-gcm") {
		t.Error("Clash SS: cipher отсутствует (A-06)")
	}
	if !strings.Contains(out, "password: secret") {
		t.Error("Clash SS: password отсутствует (A-06)")
	}
	// SS server без userinfo@
	if strings.Contains(out, "server: c2VjcmV0") || strings.Contains(out, "@ss.example.com") {
		t.Error("Clash SS: server содержит userinfo (A-06 не исправлен)")
	}
	// валидность YAML
	var m map[any]any
	if err := yaml.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("Clash YAML не парсится: %v", err)
	}
}

// A-06: sing-box JSON — VMess/SS получают type и обязательные поля.
func TestSingboxVMessAndSSFields(t *testing.T) {
	out := SingboxJSON([]string{
		vmessLink("22222222-3333-4444-5555-666666666666", "vm.example.com", 443),
		ssLink("chacha20-ietf-poly1305", "pw", "ss.example.com", 8388),
	})
	var cfg map[string]any
	if err := json.Unmarshal([]byte(out), &cfg); err != nil {
		t.Fatalf("sing-box JSON не парсится: %v", err)
	}
	obs, _ := cfg["outbounds"].([]any)
	if len(obs) == 0 {
		t.Fatal("нет outbounds")
	}
	checkField := func(tag, key, want string) {
		for _, o := range obs {
			om, _ := o.(map[string]any)
			if om["tag"] == tag {
				if om[key] != want {
					t.Errorf("sing-box %s.%s=%v want %q (A-06)", tag, key, om[key], want)
				}
				if _, hasType := om["type"]; !hasType {
					t.Errorf("sing-box %s: type отсутствует (A-06)", tag)
				}
				return
			}
		}
		t.Errorf("sing-box outbound %s не найден", tag)
	}
	checkField("vmess-test", "uuid", "22222222-3333-4444-5555-666666666666")
	checkField("vmess-test", "type", "vmess")
	checkField("ss-test", "method", "chacha20-ietf-poly1305")
	checkField("ss-test", "password", "pw")
	checkField("ss-test", "type", "shadowsocks")
}

// A-06: Xray JSON — SS server без userinfo (раньше address = userinfo@host).
func TestXrayJSONSSServerClean(t *testing.T) {
	out := XrayJSONRouting([]string{ssLink("aes-256-gcm", "pw", "clean.example.com", 8388)}, nil)
	var cfg map[string]any
	json.Unmarshal([]byte(out), &cfg)
	obs, _ := cfg["outbounds"].([]any)
	for _, o := range obs {
		om, _ := o.(map[string]any)
		if om["protocol"] == "shadowsocks" {
			st, _ := om["settings"].(map[string]any)
			servers, _ := st["servers"].([]any)
			if len(servers) == 0 {
				t.Fatal("Xray SS: нет servers")
			}
			s, _ := servers[0].(map[string]any)
			if s["address"] != "clean.example.com" {
				t.Fatalf("Xray SS address=%v want clean.example.com (A-06)", s["address"])
			}
			return
		}
	}
	t.Fatal("Xray SS outbound не найден")
}
