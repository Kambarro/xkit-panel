package api

import (
	"context"
	"net"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestRestoreReplacesLegacyRealityTagInLiveXray(t *testing.T) {
	st := testStoreAPI(t)
	xc := startTestXray(t)
	srv := NewServer(st, xc, "test", "test.local")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	ib := store.Inbound{
		Tag: realityAnchorTag, Protocol: "vless", Port: port, Listen: "127.0.0.1",
		Network: "tcp", Security: "reality", Enabled: true, InSub: true,
		Settings: `{"clients":[],"decryption":"none"}`,
		Stream:   `{"network":"tcp","security":"reality","realitySettings":{"show":false,"dest":"127.0.0.1:8443","xver":0,"serverNames":["test.local"],"privateKey":"mQghxPkdBvn4HPFr34mUhw0UcQG-t1kbuUZ8Fx1kUxU","shortIds":["ab12"]}}`,
	}
	if err := st.UpsertInbound(ib); err != nil {
		t.Fatal(err)
	}
	legacy := ib
	legacy.Tag = "preset-reality"
	if err := xc.AddInbound(context.Background(), buildInboundJSON(legacy)); err != nil {
		t.Fatal(err)
	}

	srv.RestoreInbounds()
	ctx := context.Background()
	if !srv.xrayInboundExists(ctx, realityAnchorTag) {
		t.Fatalf("%s не восстановлен в живом Xray", realityAnchorTag)
	}
	if srv.xrayInboundExists(ctx, "preset-reality") {
		t.Fatal("старый preset-reality остался в живом Xray")
	}
}
