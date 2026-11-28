package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
	"github.com/kambarro/xkit-panel/internal/xray"
	statscmd "github.com/xtls/xray-core/app/stats/command"
	"google.golang.org/grpc"
)

type onlineStatsStub struct {
	statscmd.StatsServiceClient
	users []string
}

func (s onlineStatsStub) GetAllOnlineUsers(context.Context, *statscmd.GetAllOnlineUsersRequest, ...grpc.CallOption) (*statscmd.GetAllOnlineUsersResponse, error) {
	return &statscmd.GetAllOnlineUsersResponse{Users: s.users}, nil
}

func TestClientsIncludeOnlineAndDisplayName(t *testing.T) {
	st := testStoreAPI(t)
	for _, cl := range []store.Client{
		{Email: "alice@xkit.local", Name: "Alice", UUID: "a", SubID: "a", Enabled: true},
		{Email: "bob@xkit.local", Name: "Bob", UUID: "b", SubID: "b", Enabled: true},
	} {
		if err := st.UpsertClient(cl); err != nil {
			t.Fatal(err)
		}
	}
	xc := &xray.Client{Stats: onlineStatsStub{users: []string{"user>>>alice@xkit.local>>>online"}}}
	srv := NewServer(st, xc, "test", "test.local")
	w := httptest.NewRecorder()
	srv.clients(w, httptest.NewRequest("GET", "/api/clients", nil))
	var got []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("clients=%v", got)
	}
	for _, cl := range got {
		wantOnline := cl["email"] == "alice@xkit.local"
		if cl["online"] != wantOnline {
			t.Errorf("%v: online=%v want %v", cl["email"], cl["online"], wantOnline)
		}
		if cl["name"] == "" {
			t.Errorf("%v: имя не отдано в API", cl["email"])
		}
	}
}
