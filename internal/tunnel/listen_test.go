package tunnel

import "testing"

func TestWorkingPort(t *testing.T) {
	for tr, want := range map[Transport]string{TCPReality: "tcp", XHTTPReality: "tcp", WSTLS: "tcp", GRPCTLS: "tcp", Hysteria2: "udp", "awg": "udp", "unknown": ""} {
		if got := tr.PortProtocol(); got != want {
			t.Errorf("%s: %s", tr, got)
		}
		ib, err := (Params{Transport: tr, Port: 34567}).NodeInbound()
		if tr == "awg" || want == "" {
			if err == nil {
				t.Errorf("not an Xray transport: %s", tr)
			}
			continue
		}
		if err != nil || ib["listen"] != "0.0.0.0" || ib["port"] != 34567 {
			t.Errorf("%s: %v %v", tr, ib, err)
		}
	}
}
