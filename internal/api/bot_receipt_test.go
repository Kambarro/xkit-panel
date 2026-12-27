package api

import (
	"github.com/kambarro/xkit-panel/internal/store"
	"testing"
)

func TestTelegramProvisionEmptyReceipt(t *testing.T) {
	st := testStoreAPI(t)
	xc := startTestXray(t)
	srv := NewServer(st, xc, "test", "test.local")
	cl := store.Client{Email: "testuser@example.org", Name: "testuser", UUID: "11111111-2222-3333-4444-555555555555", SubID: "sample", Enabled: true, Country: "any"}
	if err := st.UpsertClient(cl); err != nil {
		t.Fatal(err)
	}
	if ok, err := srv.clientsAPI().ProvisionWithReceipt(t.Context(), cl.Email); err != nil || ok {
		t.Errorf("empty receipt: ok=%v err=%v", ok, err)
	}
	if srv.botControl().HasLinks(cl.UUID, cl.Email, cl.Name, cl.SubID) {
		t.Error("legacy fallback without a live inbound counted as issued access")
	}
	addTestVLESSInbound(t, st, xc, "ws-in")
	if err := st.SetInboundInSub("ws-in", true); err != nil {
		t.Fatal(err)
	}
	if err := srv.ProvisionBotClientAccess(t.Context(), cl.Email); err != nil || !inboundUserExists(t, srv, "ws-in", cl.Email) || !srv.botControl().HasLinks(cl.UUID, cl.Email, cl.Name, cl.SubID) {
		t.Error("expected working profile", err)
	}
}
