package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/kambarro/xkit-panel/internal/amnezia"
)

func TestAWGStartResultSurvivesStopAndReplacement(t *testing.T) {
	awgTestSandbox(t)
	cfg := awgTunnelConfig{Port: 51821, Iface: "awg-test", Subnet: "10.9.0.0/24"}
	first, err := startAWGTunnel(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if first == "" {
		t.Fatal("empty direct start result")
	}
	if w := awgRequest(t, "stop", awgTunnelConfig{}); w.Code != 200 {
		t.Fatal(w.Code)
	}
	second, err := startAWGTunnel(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if second == "" || second == first {
		t.Fatal("replacement should have its own newly generated key")
	}
	if awgSrv.PubKey() == first {
		t.Fatal("old local result unexpectedly belongs to replacement")
	}
}

func TestAWGRestoreKeepsSavedPublicKey(t *testing.T) {
	st := awgTestSandbox(t)
	rec := awgRequest(t, "start", awgTunnelConfig{})
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	original := st.devices[0].pub
	if w := awgRequest(t, "stop", awgTunnelConfig{}); w.Code != 200 {
		t.Fatal(w.Code)
	}
	restoreAWGTunnel()
	if len(st.devices) != 2 || st.devices[1].pub != original || !st.devices[1].running {
		t.Fatal("restore rotated key or failed to start saved configuration")
	}
	rec = httptest.NewRecorder()
	handleTunnel(rec, httptest.NewRequest(http.MethodGet, "/tunnel", nil))
	var got struct {
		Running bool   `json:"running"`
		PubKey  string `json:"pub_key"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Running || got.PubKey != original {
		t.Fatal("GET after restore does not expose the saved public key")
	}
	if st.teardowns != 1 || st.setups != 2 {
		t.Fatalf("unexpected isolated NAT lifecycle: teardown=%d setup=%d", st.teardowns, st.setups)
	}
}

func TestAWGStartFailureReturnsNoSuccess(t *testing.T) {
	for _, where := range []string{"factory", "start", "nat"} {
		t.Run(where, func(t *testing.T) {
			st := awgTestSandbox(t)
			injected := fmt.Errorf("synthetic %s failure", where)
			switch where {
			case "factory":
				st.createErr = injected
			case "start":
				st.startErr = injected
			case "nat":
				st.natErr = injected
			}
			result, err := startAWGTunnel(awgTunnelConfig{Port: 51821, Iface: "awg-test", Subnet: "10.9.0.0/24"})
			if err == nil || result != "" {
				t.Fatal("failed start returned a public key/success")
			}
			rec := awgRequest(t, "start", awgTunnelConfig{})
			if rec.Code != 500 || strings.Contains(rec.Body.String(), `"ok":true`) {
				t.Fatalf("HTTP success on %s failure: %d", where, rec.Code)
			}
			if awgSrv != nil {
				t.Fatal("failed server was published")
			}
			if _, err := os.Stat(awgTunnelConfigPath); !os.IsNotExist(err) {
				t.Fatal("failed start persisted a successful config")
			}
			for _, dev := range st.devices {
				if dev.running {
					t.Fatal("failed device left running")
				}
			}
		})
	}
}

func TestAWGConcurrentStartStopReturnsOwnKey(t *testing.T) {
	awgTestSandbox(t)
	const count = 32
	type operation struct {
		cfg awgTunnelConfig
		pub string
	}
	starts := make([]operation, count)
	for i := range starts {
		priv, pub, err := amnezia.GenKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		starts[i] = operation{awgTunnelConfig{PrivKey: priv, PubKey: "untrusted-request-value", Port: 41000 + i, Iface: fmt.Sprintf("awg-test-%d", i), Subnet: "10.9.0.0/24"}, pub}
	}
	var wg sync.WaitGroup
	for _, op := range starts {
		wg.Add(3)
		go func() {
			defer wg.Done()
			rec := awgRequest(t, "start", op.cfg)
			var got struct {
				OK     bool   `json:"ok"`
				PubKey string `json:"pub_key"`
				Port   int    `json:"port"`
				Iface  string `json:"iface"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Error(err)
				return
			}
			if rec.Code != 200 || !got.OK || got.PubKey != op.pub || got.Port != op.cfg.Port || got.Iface != op.cfg.Iface {
				t.Error("concurrent start returned another operation's public result")
			}
			if strings.Contains(rec.Body.String(), op.cfg.PrivKey) {
				t.Error("private key in response")
			}
		}()
		go func() {
			defer wg.Done()
			if rec := awgRequest(t, "stop", awgTunnelConfig{}); rec.Code != 200 {
				t.Error(rec.Code)
			}
		}()
		go func() {
			defer wg.Done()
			rec := httptest.NewRecorder()
			handleTunnel(rec, httptest.NewRequest(http.MethodGet, "/tunnel", nil))
			if rec.Code != 200 {
				t.Error(rec.Code)
			}
		}()
	}
	wg.Wait() // no stub cleanup while any request goroutine can still use it
}
