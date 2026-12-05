package main

import (
	"testing"

	"github.com/kambarro/xkit-panel/internal/amnezia"
)

func TestAWGStartRejectsEmptyDevicePublicKey(t *testing.T) {
	st := awgTestSandbox(t)
	factory := newAWGTunnelServer
	newAWGTunnelServer = func(cfg amnezia.ServerConfig) (awgTunnelServer, error) {
		srv, err := factory(cfg)
		if err == nil {
			srv.(*testAWGDevice).pub = ""
		}
		return srv, err
	}
	rec := awgRequest(t, "start", awgTunnelConfig{})
	if rec.Code != 500 {
		t.Fatalf("empty backend key accepted, HTTP=%d", rec.Code)
	}
	if st.setups != 0 {
		t.Fatal("NAT was configured before a usable public key was verified")
	}
	if awgSrv != nil {
		t.Fatal("unusable device published as running")
	}
	for _, srv := range st.devices {
		if srv.running {
			t.Fatal("unusable device not stopped")
		}
	}
}
