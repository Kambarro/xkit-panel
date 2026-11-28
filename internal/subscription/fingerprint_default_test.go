package subscription

import (
	"net/url"
	"strings"
	"testing"
)

func TestDefaultFingerprintFirefoxEverywhere(t *testing.T) {
	for _, security := range []string{"reality", "tls"} {
		t.Run(security, func(t *testing.T) {
			spec := InboundSpec{
				Tag: "test-" + security, Protocol: "vless", Port: 443,
				Network: "tcp", Security: security,
				Settings: map[string]any{}, Stream: map[string]any{},
			}
			link := LinkForInbound(spec, "b831381d-6324-4d53-ad4f-8cda48b30811", "client@example.com", "", "vpn.example.com")
			u, err := url.Parse(link)
			if err != nil {
				t.Fatal(err)
			}
			if got := u.Query().Get("fp"); got != "firefox" {
				t.Errorf("raw fp=%q, want firefox", got)
			}

			clash := ClashYAML([]string{link})
			if !strings.Contains(clash, "client-fingerprint: firefox") || strings.Contains(clash, "client-fingerprint: chrome") {
				t.Errorf("Clash default fingerprint is not firefox")
			}
			singbox := SingboxJSON([]string{link})
			if !strings.Contains(singbox, `"fingerprint": "firefox"`) || strings.Contains(singbox, `"fingerprint": "chrome"`) {
				t.Errorf("sing-box default fingerprint is not firefox")
			}
			xray := XrayJSON([]string{link})
			if !strings.Contains(xray, `"fingerprint": "firefox"`) || strings.Contains(xray, `"fingerprint": "chrome"`) {
				t.Errorf("Xray JSON default fingerprint is not firefox")
			}
		})
	}
}
