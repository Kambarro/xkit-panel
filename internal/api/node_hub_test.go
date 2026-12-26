package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// A read-only view of the connection must not request the client configuration.
func TestNodeHubCascadeSummary(t *testing.T) {
	const id = "node-hub-summary-test"
	s := new(Server)
	get := func() map[string]any {
		w := httptest.NewRecorder()
		s.awgCascadeStatus(w, httptest.NewRequest("GET", "/api/nodes/awg-cascade?summary=1&id="+id, nil))
		var d map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil || d["id"] != id {
			t.Fatal("missing summary for the requested node")
		}
		return d
	}
	if d := get(); len(d) != 2 || d["running"] != false {
		t.Fatal("expected an inactive cascade")
	}
	cascadesMu.Lock()
	cascades[id] = &awgCascade{nodeID: id, running: true, socksPort: 12001, nodePort: 51821}
	cascadesMu.Unlock()
	t.Cleanup(func() { cascadesMu.Lock(); delete(cascades, id); cascadesMu.Unlock() })
	if d := get(); len(d) != 4 || d["running"] != true || d["awg_port"] != float64(51821) || d["socks_port"] != float64(12001) {
		t.Fatal("only ID, state and ports are appropriate for the node card")
	}
}
