package api

import (
	"net/http/httptest"
	"testing"
)

func TestBalancerViewCountReadFailureDoesNotPublishZero(t *testing.T) {
	st := countFixtureAPI(t)
	if _, err := st.DB().Exec(`DROP TABLE assignments`); err != nil {
		t.Fatal(err)
	}
	s := NewServer(st, nil, "test", "count.test")
	w := httptest.NewRecorder()
	s.balancerView(w, httptest.NewRequest("GET", "/api/balancer", nil))
	if w.Code < 500 {
		t.Fatalf("unavailable counts must not be published as successful zeros: HTTP %d: %s", w.Code, w.Body.String())
	}
}
