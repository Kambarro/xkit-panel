package tunnel

import "testing"

func TestTCPMSSAddressFamily(t *testing.T) {
	for _, tc := range []struct {
		host string
		want int
	}{{"192.0.2.18", 1360}, {"node.example.invalid", 1360}, {"2001:db8::23", 1340}, {"::ffff:192.0.2.18", 1360}} {
		p := Params{Host: tc.host, MTU: 1400, Transport: TCPReality}
		if p.tcpMSS() != 1360 {
			t.Fatal("legacy profile changed without explicit family")
		}
		p.ExplicitFamily = true
		if got := p.tcpMSS(); got != tc.want {
			t.Errorf("%s: MSS=%d want %d", tc.host, got, tc.want)
		}
	}
}
