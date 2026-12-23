package nodesapi

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestLegacyComparisonNoRecommendation(t *testing.T) {
	st := providerStore(t)
	api := New(st)
	const id = "legacy-comparison"
	if err := st.UpsertNode(store.Node{ID: id, Host: "site.invalid", Enabled: true, SSHPort: 31000, Tunnel: "hysteria2", Port: 8444}); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{`"done":true`, `"done":false,"isolated":false`} {
		saved := `{` + state + `,"node_id":"legacy-comparison","best":"ws-tls","best_family":"ipv6","results":[{"transport":"tcp-reality","family":"ipv4","ok":true,"rtt_ms":3}]}`
		if err := st.SetSetting("survey_"+id, saved); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		api.SurveyStatus(w, httptest.NewRequest("GET", "/?id="+id, nil))
		var got map[string]json.RawMessage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got["best"] != nil || got["best_family"] != nil || got["results"] == nil || st.GetSetting("survey_"+id, "") != saved {
			t.Errorf("legacy report must retain measurements without a recommendation: %s", w.Body.String())
		}
	}
}
