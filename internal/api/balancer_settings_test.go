package api

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/balancer"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLivePolicyConcurrentPOST(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "test", "example.test")
	c := balancer.NewController(st, nil)
	s.SetController(c)
	start := make(chan struct{})
	results := make(chan int, 4)
	for _, body := range []string{`{"probe_sec":17}`, `{"reeval_sec":11}`, `{"enforce_sec":45}`, `{"quality_window_hours":6}`} {
		go func() {
			<-start
			w := httptest.NewRecorder()
			s.balancerSettings(w, httptest.NewRequest("POST", "/api/balancer/settings", strings.NewReader(body)))
			results <- w.Code
		}()
	}
	close(start)
	for range 4 {
		if status := <-results; status != 200 {
			t.Errorf("POST: %d", status)
		}
	}
	b := st.BalancerSettings()
	if b.ProbeSec != 17 || b.ReevalSec != 11 || b.EnforceSec != 45 || b.QualityWindowHours != 6 || c.ProbeInterval != 17*time.Second || c.ReevalInterval != 11*time.Second || c.EnforceInterval != 45*time.Second {
		t.Fatalf("database and live intervals diverged: %+v %v %v %v", b, c.ProbeInterval, c.ReevalInterval, c.EnforceInterval)
	}
}
func TestLivePolicyAPI(t *testing.T) {
	st := testStoreAPI(t)
	s := NewServer(st, nil, "test", "example.test")
	do := func(body string, status int) map[string]any {
		t.Helper()
		m := "GET"
		if body != "" {
			m = "POST"
		}
		w := httptest.NewRecorder()
		s.balancerSettings(w, httptest.NewRequest(m, "/api/balancer/settings", strings.NewReader(body)))
		if w.Code != status {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		var d map[string]any
		if status == 200 {
			if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	d := do("", 200)
	if d["quality_gap"] != 5.0 || d["quality_confirmations"] != 2.0 || d["quality_window_hours"] != 24.0 || d["limits"] == nil || d["recommended"] == nil {
		t.Fatalf("missing policy: %v", d)
	}
	do(`{"quality_gap":8,"quality_confirmations":3,"quality_window_hours":6,"reeval_sec":10,"select_by_quality":true}`, 200)
	do(`{"node_alert_pct":93}`, 200)
	for _, bad := range []string{`{"node_alert_pct":0}`, `{"node_alert_pct":101}`, `{"node_alert_pct":1.5}`, `{"node_alert_pct":null}`} {
		do(bad, 400)
	}
	do(`{"probe_sec":8}`, 200)
	if got := do("", 200); got["node_alert_pct"] != 93.0 || got["alert_pct"] != 90.0 {
		t.Fatal(got)
	}
	d = do("", 200)
	if d["quality_gap"] != 8.0 || d["quality_confirmations"] != 3.0 || d["quality_window_hours"] != 6.0 || d["reeval_sec"] != 10.0 || d["select_by_quality"] != true || d["probe_sec"] != 8.0 {
		t.Fatal(d)
	}
	for _, b := range []string{`{"quality_gap":0}`, `{"quality_confirmations":11}`, `{"quality_window_hours":25}`, `{"probe_sec":4}`, `{"reeval_sec":999999}`, `{"alert_pct":101}`, `{"probe_timeout_sec":0}`, `{"reeval_sec":null}`, `{"bad":9}`, `{} {}`, `null`} {
		do(b, 400)
	}
	before := st.BalancerSettings()
	if _, err := st.DB().Exec(`CREATE TRIGGER reject_bal BEFORE UPDATE ON settings WHEN NEW.key='bal_select_by_quality' BEGIN SELECT RAISE(ABORT,'reject'); END`); err != nil {
		t.Fatal(err)
	}
	do(`{"probe_sec":9,"select_by_quality":false}`, 500)
	if st.BalancerSettings() != before {
		t.Fatal("partial write")
	}
	if _, err := st.DB().Exec(`ALTER TABLE settings RENAME TO inaccessible`); err != nil {
		t.Fatal(err)
	}
	do("", 500)
	do(`{"probe_sec":9}`, 500)
}
