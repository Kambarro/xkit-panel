package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestNodeSettingsInlineReceipt(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: "a", Name: "Fixture", Host: "node.invalid", Country: "DE", TunnelCfg: "fixture-config", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	s := &Server{store: st}
	req := httptest.NewRequest("POST", "/api/nodes/settings", strings.NewReader(`{"id":"a","note":"abc"}`))
	req.Header.Set("X-XKIT-Receipt", "settings")
	rec := httptest.NewRecorder()
	s.nodeSettings(rec, req)
	var resp struct {
		OK   bool           `json:"ok"`
		Node map[string]any `json:"node"`
	}
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &resp) != nil || !resp.OK || resp.Node["Note"] != "abc" || resp.Node["ID"] != "a" {
		t.Fatal("wrong receipt")
	}
	for _, key := range []string{"TunnelCfg", "LastGoodCfg"} {
		if _, ok := resp.Node[key]; ok {
			t.Errorf("inline receipt included %s", key)
		}
	}
	if n := s.getNode("a"); n == nil || n.TunnelCfg != "fixture-config" {
		t.Fatal("tunnel configuration changed")
	}
	bad := httptest.NewRequest("POST", "/api/nodes/settings", strings.NewReader(`{"id":"a","name":"<invalid>"}`))
	rejected := httptest.NewRecorder()
	s.nodeSettings(rejected, bad)
	if rejected.Code != 400 || s.getNode("a").Name != "Fixture" {
		t.Fatal("renaming must enforce the same name rules as creation")
	}
}
