package subscription

import (
	"strings"
	"testing"
)

func TestVLESSProjection(t *testing.T) {
	const settings = `{"clients":[{"email":"other","password":"wrong"},{"email":"u","password":"individual"}],"realityPub":"pub","realitySid":"ab","realitySni":"edge.example","fingerprint":"firefox","subSni":"hidden.example"}`
	parse := func(p, s string) InboundSpec {
		return ParseInboundSpec("tag", p, 443, "tcp", "reality", s, `{"tlsSettings":{"serverName":"edge.example"}}`)
	}
	for _, p := range []string{"trojan", "shadowsocks"} {
		if clientAuth(parse(p, settings).Settings, "u") != "individual" {
			t.Fatal(p)
		}
	}
	spec := parse("vless", settings)
	if _, ok := spec.Settings["clients"]; ok {
		t.Fatal("unnecessary VLESS client roster retained")
	}
	for k, v := range map[string]string{"realityPub": "pub", "realitySid": "ab", "realitySni": "edge.example", "fingerprint": "firefox", "subSni": "hidden.example"} {
		if spec.Settings[k] != v {
			t.Fatal(k)
		}
	}
	big := `{"clients":[` + strings.Repeat(`{"id":"dummy"},`, 999) + `{}]}`
	if a := testing.AllocsPerRun(5, func() { parse("vless", big) }); a > 100 {
		t.Fatalf("roster decoded: %.0f allocs", a)
	}
}
