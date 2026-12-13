package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/xtls/xray-core/infra/conf"
)

func prepareRealityFlowTest(t *testing.T) {
	t.Helper()
	if info, err := os.Stat("/usr/local/bin/xray"); err != nil || info.IsDir() {
		t.Skip("protocol creation requires the local Xray CLI for x25519 key generation")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ufw"), []byte("#!/bin/sh\necho 'Status: active'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
}

func assertStoredRealityTarget(t *testing.T, ib *store.Inbound, wantDest, wantSNI string) {
	t.Helper()
	if ib == nil {
		t.Fatal("created inbound was not saved")
	}
	var stream struct {
		Reality conf.REALITYConfig `json:"realitySettings"`
	}
	if err := json.Unmarshal([]byte(ib.Stream), &stream); err != nil {
		t.Fatal(err)
	}
	var dest string
	if err := json.Unmarshal(stream.Reality.Dest, &dest); err != nil {
		t.Fatal(err)
	}
	if dest != wantDest || len(stream.Reality.ServerNames) != 1 || stream.Reality.ServerNames[0] != wantSNI {
		t.Fatalf("saved target=%q SNI=%v, want target=%q SNI=%q", dest, stream.Reality.ServerNames, wantDest, wantSNI)
	}
	if _, err := stream.Reality.Build(); err != nil {
		t.Fatalf("stored REALITY settings are rejected by Xray: %v", err)
	}
}

func TestWizardRealitySelectionReachesStoredXraySettings(t *testing.T) {
	prepareRealityFlowTest(t)
	for _, preset := range []string{"reality", "xhttp"} {
		t.Run(preset, func(t *testing.T) {
			st := testStoreAPI(t)
			srv := NewServer(st, nil, "test", "panel.example.com")
			body := `{"selected":["` + preset + `"],"reality_dest":"selected.example.com"}`
			w := httptest.NewRecorder()
			srv.wizardProtocols(w, httptest.NewRequest(http.MethodPost, "/api/wizard/protocols", strings.NewReader(body)))
			if w.Code != http.StatusOK {
				t.Fatalf("wizard HTTP %d: %s", w.Code, w.Body.String())
			}
			inbounds, err := st.AllInbounds()
			if err != nil || len(inbounds) != 1 {
				t.Fatalf("inbounds count=%d, error=%v", len(inbounds), err)
			}
			assertStoredRealityTarget(t, &inbounds[0], "selected.example.com:443", "selected.example.com")
		})
	}
}

func TestManualRealityTargetPreservesExplicitSNI(t *testing.T) {
	prepareRealityFlowTest(t)
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "panel.example.com")
	w := httptest.NewRecorder()
	body := `{"protocol":"vless","network":"tcp","security":"reality","port":18444,"dest":"192.0.2.10","sni":"front.example.com"}`
	srv.createInbound(w, httptest.NewRequest(http.MethodPost, "/api/inbounds", strings.NewReader(body)))
	if w.Code != http.StatusOK {
		t.Fatalf("create HTTP %d: %s", w.Code, w.Body.String())
	}
	inbounds, err := st.AllInbounds()
	if err != nil || len(inbounds) != 1 {
		t.Fatalf("inbounds count=%d, error=%v", len(inbounds), err)
	}
	assertStoredRealityTarget(t, &inbounds[0], "192.0.2.10:443", "front.example.com")
}
