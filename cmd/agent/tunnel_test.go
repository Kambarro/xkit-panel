package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/amnezia"
	"golang.org/x/crypto/curve25519"
)

// A fake device keeps the real HTTP/start/keygen/persistence flow, but cannot create TUN/NAT.
type testAWGDevice struct {
	cfg      amnezia.ServerConfig
	pub      string
	running  bool
	startErr error
}

func (s *testAWGDevice) StartWithPeer(amnezia.Peer) error {
	if s.startErr != nil {
		return s.startErr
	}
	s.running = true
	return nil
}
func (s *testAWGDevice) Stop()             { s.running = false }
func (s *testAWGDevice) Running() bool     { return s.running }
func (s *testAWGDevice) Port() int         { return s.cfg.Port }
func (s *testAWGDevice) PubKey() string    { return s.pub }
func (s *testAWGDevice) PeersUAPI() string { return "synthetic-test-uapi" }

type awgSandbox struct {
	devices   []*testAWGDevice
	createErr error
	startErr  error
	natErr    error
	setups    int
	teardowns int
}

func awgTestSandbox(t *testing.T) *awgSandbox {
	t.Helper()
	oldNew, oldSetup, oldTeardown, oldPath := newAWGTunnelServer, setupAWGTunnelNAT, teardownAWGTunnelNAT, awgTunnelConfigPath
	oldSrv, oldCfg := awgSrv, awgCfg
	st := &awgSandbox{}
	awgSrv, awgCfg = nil, nil
	awgTunnelConfigPath = filepath.Join(t.TempDir(), "awg-tunnel.json")
	newAWGTunnelServer = func(cfg amnezia.ServerConfig) (awgTunnelServer, error) {
		if st.createErr != nil {
			return nil, st.createErr
		}
		raw, err := base64.StdEncoding.DecodeString(cfg.PrivKey)
		if err != nil {
			return nil, err
		}
		pub, err := curve25519.X25519(raw, curve25519.Basepoint)
		if err != nil {
			return nil, err
		}
		dev := &testAWGDevice{cfg: cfg, pub: base64.StdEncoding.EncodeToString(pub), startErr: st.startErr}
		st.devices = append(st.devices, dev)
		return dev, nil
	}
	setupAWGTunnelNAT = func(string, string, int) error { st.setups++; return st.natErr }
	teardownAWGTunnelNAT = func(string, string, int) { st.teardowns++ }
	t.Cleanup(func() {
		newAWGTunnelServer, setupAWGTunnelNAT, teardownAWGTunnelNAT, awgTunnelConfigPath = oldNew, oldSetup, oldTeardown, oldPath
		awgSrv, awgCfg = oldSrv, oldCfg
	})
	return st
}

func awgRequest(t *testing.T, action string, cfg awgTunnelConfig) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]any{"action": action, "config": cfg})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	handleTunnel(rec, httptest.NewRequest(http.MethodPost, "/tunnel", strings.NewReader(string(body))))
	return rec
}

func TestAWGStartReturnsActualPublicKey(t *testing.T) {
	for _, provided := range []bool{false, true} {
		t.Run(fmt.Sprintf("provided-private=%t", provided), func(t *testing.T) {
			st := awgTestSandbox(t)
			cfg := awgTunnelConfig{}
			if provided {
				priv, _, err := amnezia.GenKeyPair()
				if err != nil {
					t.Fatal(err)
				}
				cfg.PrivKey = priv
				cfg.PubKey = "untrusted-public-key-from-request"
			}
			rec := awgRequest(t, "start", cfg)
			if rec.Code != 200 {
				t.Fatalf("HTTP=%d", rec.Code)
			}
			var response struct {
				OK      bool   `json:"ok"`
				Running bool   `json:"running"`
				PubKey  string `json:"pub_key"`
				Port    int    `json:"port"`
				Iface   string `json:"iface"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			if len(st.devices) != 1 {
				t.Fatal("device not created")
			}
			if response.PubKey == "" || response.PubKey != st.devices[0].pub {
				t.Fatal("HTTP start returned empty/request-supplied key instead of the started server's key")
			}
			if !response.OK || !response.Running || response.Port != 51821 || response.Iface != "awg-cascade" {
				t.Fatalf("response contract failed: %+v", response)
			}
			if strings.Contains(rec.Body.String(), "priv_key") || strings.Contains(rec.Body.String(), st.devices[0].cfg.PrivKey) {
				t.Fatal("private key exposed in HTTP response")
			}
			saved, err := os.ReadFile(awgTunnelConfigPath)
			if err != nil {
				t.Fatal(err)
			}
			var disk awgTunnelConfig
			if err := json.Unmarshal(saved, &disk); err != nil {
				t.Fatal(err)
			}
			if disk.PubKey != response.PubKey {
				t.Fatal("persisted public key differs from HTTP result")
			}
		})
	}
}
