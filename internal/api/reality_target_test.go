package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateInboundRejectsInvalidRealityTargetBeforeMutation(t *testing.T) {
	// Never let this boundary regression test change the host firewall.
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ufw"), []byte("#!/bin/sh\necho 'Status: active'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	st := testStoreAPI(t)
	srv := NewServer(st, nil, "test", "panel.example.com")
	r := httptest.NewRequest(http.MethodPost, "/api/inbounds", strings.NewReader(`{"protocol":"vless","network":"tcp","security":"reality","port":18444,"dest":"example.com/unsafe"}`))
	w := httptest.NewRecorder()
	srv.createInbound(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "REALITY target") {
		t.Fatalf("bad target must fail validation before keygen/gRPC: HTTP %d: %s", w.Code, w.Body.String())
	}
	inbounds, err := st.AllInbounds()
	if err != nil || len(inbounds) != 0 {
		t.Fatalf("invalid target changed saved protocols: %v, error=%v", inbounds, err)
	}
}
