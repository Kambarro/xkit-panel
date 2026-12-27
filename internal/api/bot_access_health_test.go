package api

import (
	"context"
	"github.com/kambarro/xkit-panel/internal/store"
	"testing"
	"time"
)

func TestTelegramProvisionRefusesMissingRuntime(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "test", "test.local")
	c := store.Client{Email: "testuser", Enabled: true, Country: "any", UUID: "test", SubID: "sample"}
	if err := st.UpsertClient(c); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertInbound(store.Inbound{Tag: "test", Port: 18454, Enabled: true, InSub: true, Protocol: "vless", Network: "ws", Security: "tls", Stream: `{}`, Settings: `{}`}); err != nil {
		t.Fatal(err)
	}
	if err := s.ProvisionBotClientAccess(t.Context(), c.Email); err == nil {
		t.Fatal("reported live access without Xray")
	}
}

func TestTelegramWatchConnectionFailure(t *testing.T) {
	st := testStoreAPI(t)
	xc := startTestXray(t)
	if err := xc.Close(); err != nil {
		t.Fatal(err)
	}
	s := NewServer(st, xc, "test", "test.local")
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	s.watchXrayRestartEvery(ctx, 30*time.Millisecond)
	var count int
	if err := st.DB().QueryRow(`SELECT COUNT(*) FROM events WHERE kind='xray_watch' AND severity='error'`).Scan(&count); err != nil || count != 1 {
		t.Fatal("expected one alert event for sustained connection failure", count, err)
	}
}
