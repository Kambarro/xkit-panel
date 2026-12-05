package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestAssignSquadRollsBackWhenXrayUnavailable(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertClient(store.Client{
		Email: "squad-user@xkit.local", UUID: "66666666-6666-4666-8666-666666666666",
		SubID: "squad-user", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertInbound(store.Inbound{
		Tag: "vless-live", Protocol: "vless", Port: 4444, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertSquad(store.Squad{ID: "restricted", Name: "Restricted", Inbounds: []string{"other"}}); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(st, nil, "test", "vpn.example.com")
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/squads/assign",
		strings.NewReader(`{"email":"squad-user@xkit.local","squad_id":"restricted"}`))
	srv.assignSquad(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when Xray is unavailable, got %d body=%s", w.Code, w.Body.String())
	}
	var squadID string
	if err := st.DB().QueryRow(`SELECT squad_id FROM clients WHERE email=?`, "squad-user@xkit.local").Scan(&squadID); err != nil {
		t.Fatal(err)
	}
	if squadID != "" {
		t.Fatalf("squad assignment was not rolled back: %q", squadID)
	}
}
