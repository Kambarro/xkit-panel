package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDashboardExactWarning(t *testing.T) {
	st := testStoreAPI(t)
	if err := st.UpsertNode(store.Node{ID: "a", Name: "Fixture", Host: "192.0.2.1", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetNodeBilling("a", 10000000, 7, 1, 97); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SetNodeWarning(t.Context(), "a", 90); err != nil {
		t.Fatal(err)
	}
	s := NewServer(st, nil, "test", "example.test")
	for i, delta := range []int64{(9000000 << 30) - 1, 1} {
		if err := st.AddNodeTraffic("a", delta); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.dashboard(w, httptest.NewRequest("GET", "/api/dashboard", nil))
		var d struct {
			Nodes []struct {
				Billing map[string]any `json:"billing"`
			} `json:"nodes"`
		}
		if json.Unmarshal(w.Body.Bytes(), &d) != nil || len(d.Nodes) != 1 || d.Nodes[0].Billing["warning_reached"] != (i == 1) {
			t.Fatalf("dashboard warning incorrect at step %d", i)
		}
		w = httptest.NewRecorder()
		s.nodeBilling(w, httptest.NewRequest("GET", "/api/nodes/billing?id=a", nil))
		var b map[string]any
		if json.Unmarshal(w.Body.Bytes(), &b) != nil || b["warning_reached"] != (i == 1) {
			t.Fatalf("node warning incorrect at step %d", i)
		}
	}
}
