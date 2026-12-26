package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	proxycmd "github.com/xtls/xray-core/app/proxyman/command"
)

func TestDoctorFixRealityCreatesAndStartsInbound(t *testing.T) {
	s := testStoreAPI(t)
	xc := startTestXray(t)
	srv := NewServer(s, xc, "test", "test.local")
	if err := s.UpsertClient(store.Client{
		Email: "client@example.com", UUID: "b831381d-6324-4d53-ad4f-8cda48b30811",
		SubID: "0123456789abcdef", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	defer ln.Close()
	cfg := fmt.Sprintf(`{"inbounds":[{
		"tag":"vless-reality","listen":"127.0.0.1","port":%d,"protocol":"vless",
		"settings":{"clients":[],"decryption":"none"},
		"streamSettings":{"network":"tcp","security":"reality","realitySettings":{
			"show":false,"dest":"127.0.0.1:8443","xver":0,"serverNames":["test.local"],
			"privateKey":"mQghxPkdBvn4HPFr34mUhw0UcQG-t1kbuUZ8Fx1kUxU","shortIds":["ab12"]}}
	}]}`, port)
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	oldPath := masterConfigPath
	masterConfigPath = cfgPath
	t.Cleanup(func() { masterConfigPath = oldPath })
	t.Setenv("XKIT_REALITY_PUB", "mQghxPkdBvn4HPFr34mUhw0UcQG-t1kbuUZ8Fx1kUxU")
	t.Setenv("XKIT_REALITY_SID", "ab12")

	// Keep the configured port busy on the first attempt. Loading an anchor
	// from config.json must not advertise it until the live add succeeds.
	if err := srv.fixReality(httptest.NewRequest(http.MethodPost, "/api/doctor/fix", nil)); err == nil {
		t.Fatal("busy port accepted")
	}
	if got, e := s.GetInbound(realityAnchorTag); e != nil || (got != nil && got.Enabled) {
		t.Fatal("failed REALITY listener left enabled")
	}
	links := func() []string {
		return srv.SubscriptionLinks("b831381d-6324-4d53-ad4f-8cda48b30811", "client@example.com", "fixture", "0123456789abcdef")
	}
	if len(links()) != 0 || s.ProtocolAllowed("client@example.com", realityAnchorTag) || srv.xrayInboundExists(t.Context(), realityAnchorTag) {
		t.Fatal("failed REALITY listener published")
	}
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/doctor/fix", strings.NewReader(`{"id":"reality"}`))
	rec := httptest.NewRecorder()
	srv.doctorFix(rec, req)
	var response map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if ok, _ := response["ok"].(bool); !ok {
		t.Fatalf("doctorFix: %s", rec.Body.String())
	}

	ib, err := s.GetInbound("vless-reality")
	if err != nil || ib == nil {
		t.Fatalf("reality missing in DB: ib=%v err=%v", ib, err)
	}
	if !ib.Enabled || !ib.InSub || ib.Port != port {
		t.Fatalf("DB inbound=%+v", ib)
	}
	if !srv.xrayInboundExists(context.Background(), "vless-reality") {
		t.Fatal("reality missing in live Xray")
	}
	users, err := xc.Handler.GetInboundUsersCount(context.Background(), &proxycmd.GetInboundUserRequest{Tag: "vless-reality"})
	if err != nil {
		t.Fatal(err)
	}
	if users.Count != 1 {
		t.Fatalf("live users=%d, want 1", users.Count)
	}
	if got := links(); len(got) != 1 || !strings.Contains(got[0], fmt.Sprintf(":%d?", port)) {
		t.Fatal("recovered listener missing from subscription")
	}
}
