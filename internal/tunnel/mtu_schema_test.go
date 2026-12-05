package tunnel

import (
	"encoding/json"
	"testing"

	// pinned Xray conf layer — proves which sockopt/hysteria fields the kernel
	// actually consumes, instead of asserting on raw JSON keys.
	xconf "github.com/xtls/xray-core/infra/conf"
)

// A-01 regression: Xray SocketConfig has NO `mtu` json field — it is silently
// dropped. The TCP path is `tcpMaxSeg`. HysteriaConfig has NO `udpMTU` field.
// This test decodes generated streamSettings through the real conf structs so a
// future schema drift is caught here, not in a JSON-readback test.

func decodeSockopt(t *testing.T, stream map[string]any) *xconf.SocketConfig {
	t.Helper()
	ss, _ := stream["streamSettings"].(map[string]any)
	if ss == nil {
		t.Fatal("нет streamSettings")
	}
	raw, _ := ss["sockopt"]
	if raw == nil {
		return nil
	}
	b, _ := json.Marshal(raw)
	var sc xconf.SocketConfig
	if err := json.Unmarshal(b, &sc); err != nil {
		t.Fatalf("sockopt не декодируется ядром: %v", err)
	}
	return &sc
}

func TestMTUTcpRealityUsesTcpMaxSegNotMtu(t *testing.T) {
	p := Params{Transport: TCPReality, Host: "1.2.3.4", Port: 443, UUID: "u",
		PrivateKey: "k", ShortID: "s", MTU: 1400}
	ib, err := p.NodeInbound()
	if err != nil {
		t.Fatal(err)
	}
	sc := decodeSockopt(t, ib)
	if sc == nil {
		t.Fatal("sockopt отсутствует — MTU не применён вообще")
	}
	if sc.TCPMaxSeg != 1400-40 {
		t.Fatalf("tcpMaxSeg=%d, ожидалось %d (MTU-40 для IPv4)", sc.TCPMaxSeg, 1400-40)
	}
	// контроль: ядро не имеет поля mtu — записанное `mtu` исчезнет после Build.
	if raw, _ := ib["streamSettings"].(map[string]any)["sockopt"].(map[string]any); raw != nil {
		if _, ok := raw["mtu"]; ok {
			t.Fatal("sockopt.mtu записан — ядро его игнорирует (A-01 не исправлен)")
		}
	}
}

func TestMTUXHTTPRealityUsesTcpMaxSeg(t *testing.T) {
	p := Params{Transport: XHTTPReality, Host: "1.2.3.4", Port: 443, UUID: "u",
		PrivateKey: "k", ShortID: "s", MTU: 1280}
	ob, err := p.MasterOutbound("node-x")
	if err != nil {
		t.Fatal(err)
	}
	sc := decodeSockopt(t, ob)
	if sc == nil || sc.TCPMaxSeg != 1280-40 {
		t.Fatalf("tcpMaxSeg=%v, ожидалось %d", sc, 1280-40)
	}
}

func TestMTUHysteria2NotAppliedNoUdpMTU(t *testing.T) {
	p := Params{Transport: Hysteria2, Host: "1.2.3.4", Port: 443, Hy2Pass: "x", MTU: 1280}
	ib, err := p.NodeInbound()
	if err != nil {
		t.Fatal(err)
	}
	ss, _ := ib["streamSettings"].(map[string]any)
	if ss == nil {
		t.Fatal("нет streamSettings")
	}
	if raw, ok := ss["sockopt"]; ok {
		t.Fatalf("Hysteria2 (UDP) не должен получать TCP sockopt, получил %v", raw)
	}
	hys, _ := ss["hysteriaSettings"].(map[string]any)
	if hys != nil {
		if _, ok := hys["udpMTU"]; ok {
			t.Fatal("hysteriaSettings.udpMTU записан — ядро его игнорирует (A-01 не исправлен)")
		}
	}
	if p.MTUSupported() {
		t.Fatal("Hysteria2 MTU не поддерживается — MTUSupported должен быть false")
	}
}
