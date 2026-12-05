package tunnel

import "testing"

func TestMTUStreamSockoptOnBothEnds(t *testing.T) {
	for _, tr := range []Transport{TCPReality, XHTTPReality, WSTLS, GRPCTLS, Hysteria2} {
		p := Params{Transport: tr, Host: "node.example", Port: 443, UUID: "uuid",
			PublicKey: "pub", PrivateKey: "priv", ShortID: "sid", SNI: "node.example",
			TLSCert: "/cert", TLSKey: "/key", Hy2Pass: "pass", MTU: 1340}
		ib, err := p.NodeInbound()
		if err != nil {
			t.Fatal(err)
		}
		ob, err := p.MasterOutbound("node-1")
		if err != nil {
			t.Fatal(err)
		}
		for name, endpoint := range map[string]map[string]any{"inbound": ib, "outbound": ob} {
			ss, _ := endpoint["streamSettings"].(map[string]any)
			so, _ := ss["sockopt"].(map[string]any)
			// A-01: TCP-транспорты — tcpMaxSeg = MTU-40 (1340-40=1300).
			// Hysteria2 (UDP) — sockopt не ставится (MTUSupported=false).
			if !p.MTUSupported() {
				if so != nil {
					t.Errorf("%s %s: Hysteria2 не должен получать sockopt, получил %v", tr, name, so)
				}
				continue
			}
			if so["tcpMaxSeg"] != 1300 {
				t.Errorf("%s %s: streamSettings.sockopt.tcpMaxSeg=%v, want 1300", tr, name, so["tcpMaxSeg"])
			}
			if _, ok := so["mtu"]; ok {
				t.Errorf("%s %s: sockopt.mtu записан — ядро его игнорирует (A-01)", tr, name)
			}
			if _, ok := endpoint["sockopt"]; ok {
				t.Errorf("%s %s: sockopt ошибочно остался на верхнем уровне", tr, name)
			}
		}
	}
}

func TestZeroMTUOmitStreamSockopt(t *testing.T) {
	p := Params{Transport: WSTLS, Host: "node.example", Port: 443, UUID: "uuid", SNI: "node.example"}
	ib, err := p.NodeInbound()
	if err != nil {
		t.Fatal(err)
	}
	ob, err := p.MasterOutbound("node-1")
	if err != nil {
		t.Fatal(err)
	}
	for name, endpoint := range map[string]map[string]any{"inbound": ib, "outbound": ob} {
		ss, _ := endpoint["streamSettings"].(map[string]any)
		if _, ok := ss["sockopt"]; ok {
			t.Errorf("%s: sockopt при MTU=0 должен отсутствовать", name)
		}
	}
}
