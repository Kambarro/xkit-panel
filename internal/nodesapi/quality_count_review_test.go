package nodesapi

import (
	"net/http/httptest"
	"testing"
)

func TestQualityCountReadFailureDoesNotPublishZero(t *testing.T) {
	st := countFixtureNodesAPI(t)
	if _, err := st.DB().Exec(`DROP TABLE assignments`); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	New(st).QualityAll(w, httptest.NewRequest("GET", "/api/nodes/quality/all", nil))
	if w.Code < 500 {
		t.Fatalf("unavailable counts must not be published as successful zeros: HTTP %d: %s", w.Code, w.Body.String())
	}
}
