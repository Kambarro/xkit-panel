package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestNodesIncludeEffectiveMTU(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: "node-mtu", Host: "node.example.com", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	st.SetNodeMTU("node-mtu", 1340)
	srv := NewServer(st, nil, "test", "vpn.example.com")
	rec := httptest.NewRecorder()
	srv.nodes(rec, httptest.NewRequest(http.MethodGet, "/api/nodes", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body.String())
	}
	var nodes []struct {
		ID  string `json:"id"`
		MTU int    `json:"mtu"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &nodes); err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].ID != "node-mtu" || nodes[0].MTU != 1340 {
		t.Fatalf("node MTU missing or wrong: %+v", nodes)
	}
}
