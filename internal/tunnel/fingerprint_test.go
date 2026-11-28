package tunnel

import "testing"

func TestMasterOutboundFingerprintFirefox(t *testing.T) {
	for _, transport := range []Transport{TCPReality, XHTTPReality, WSTLS, GRPCTLS, Hysteria2} {
		p := Params{Transport: transport, Host: "node.example", Port: 443, UUID: "uuid", SNI: "node.example"}
		ob, err := p.MasterOutbound("node-1")
		if err != nil {
			t.Fatalf("%s: %v", transport, err)
		}
		stream := ob["streamSettings"].(map[string]any)
		section := "tlsSettings"
		if transport == TCPReality || transport == XHTTPReality {
			section = "realitySettings"
		}
		settings := stream[section].(map[string]any)
		if got := settings["fingerprint"]; got != "firefox" {
			t.Errorf("%s fingerprint=%v, want firefox", transport, got)
		}
	}
}
