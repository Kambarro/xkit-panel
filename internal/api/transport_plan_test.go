package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestTransportPlanBlocked(t *testing.T) {
	s, admin := newAPITestServer(t)
	if err := s.store.UpsertNode(store.Node{ID: "switch", Name: "Fixture", Host: "example.com", SSHPort: 22002, Port: 443, Tunnel: "hysteria2", TunnelCfg: `{"siteManaged":true}`, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		q    string
		want int
	}{{"", 200}, {"&port=0", 400}, {"&port=65536", 400}, {"&port=1&port=2", 400}, {"&port=", 400}} {
		r := httptest.NewRequest("GET", "/api/nodes/transport/plan?id=switch&transport=tcp-reality"+tc.q, nil)
		admin(r)
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("plan %s: %d", tc.q, w.Code)
		}
		if w.Code == 200 {
			var p map[string]any
			if json.Unmarshal(w.Body.Bytes(), &p) != nil || p["applicable"] != false || p["conflict"] != true || p["suggested_port"] != float64(0) || p["shared_443"] != false || p["port"] != float64(443) || p["reason"] == "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("unsafe plan")
			}
		}
	}
}

func TestTransportConfirmedReceipt(t *testing.T) {
	isolateRestoreLock(t)
	s, admin := newAPITestServer(t)
	const id = "switch-confirm"
	if err := s.store.UpsertNode(store.Node{ID: id, Name: "Fixture", Host: "example.com", SSHPort: 22002, Port: 443, Tunnel: "hysteria2", TunnelCfg: `{"siteManaged":true}`, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { applyJobsMu.Lock(); delete(applyJobs, id); applyJobsMu.Unlock() })
	const payload = `{"id":"switch-confirm","transport":"tcp-reality","port":443,"shared_443":true,"revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","confirm":true}`
	post := func(text string, bearer bool) *httptest.ResponseRecorder {
		r := migrationRequest(text)
		r.URL.Path = "/api/nodes/transport"
		admin(r)
		if bearer {
			r.Header.Set("Authorization", "Bearer fixture")
		}
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		if w.Code == 202 {
			pollApplyDone(t, id)
		}
		return w
	}
	if w := post(strings.Replace(payload, `"confirm":true`, `"confirm":false`, 1), false); w.Code != 400 {
		t.Fatalf("unconfirmed: %d", w.Code)
	}
	if w := post(payload, true); w.Code != 403 {
		t.Fatalf("bearer: %d", w.Code)
	}
	unlock, err := panelUpdateAcquireLock()
	if err != nil {
		t.Fatal(err)
	}
	busy := post(payload, false)
	unlock()
	if busy.Code != 409 {
		t.Fatalf("busy: %d", busy.Code)
	}
	w := post(payload, false)
	var receipt map[string]any
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &receipt) != nil || receipt["kind"] != "transport" || receipt["status"] != "pending" {
		t.Fatal("missing receipt", w.Code)
	}
	job, _ := receipt["job_id"].(string)
	got := migrationJobStatus(id, job)
	if job == "" || job == id || got["status"] != "error" || got["kind"] != "transport" || got["done"] != true || migrationJobStatus(id, id)["status"] != "unknown" {
		t.Fatal("wrong result")
	}
}
func TestTransportResultBoundToJob(t *testing.T) {
	st := testStoreAPI(t)
	s, _ := setupAWGTransportFixture(t, st)
	id := awgRegressionNode
	t.Cleanup(func() { applyJobsMu.Lock(); delete(applyJobs, id); applyJobsMu.Unlock() })
	w := httptest.NewRecorder()
	s.Router().ServeHTTP(w, httptest.NewRequest("POST", "/api/nodes/transport", strings.NewReader(`{"id":"`+id+`","transport":"ws"}`)))
	var r map[string]any
	if w.Code == 202 {
		pollApplyDone(t, id)
	}
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &r) != nil || r["kind"] != "transport" {
		t.Fatal("wrong receipt", w.Code)
	}
	job, _ := r["job_id"].(string)
	if job == "" || job == id {
		t.Fatal("not a unique receipt")
	}
	for _, token := range []string{job, "wrong"} {
		status := httptest.NewRecorder()
		s.nodeApplyStatus(status, httptest.NewRequest("GET", "/api/nodes/apply-status?id="+id+"&job_id="+token, nil))
		var got map[string]any
		if json.Unmarshal(status.Body.Bytes(), &got) != nil || status.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("invalid status")
		}
		if token == job {
			if got["kind"] != "transport" || got["job_id"] != job || got["status"] != "applied" || got["done"] != true || got["transport"] != "ws-tls" || got["port"] != float64(443) {
				t.Fatalf("unexpected result %v", got["status"])
			}
		} else if got["status"] != "unknown" || got["done"] != false {
			t.Fatal("accepted foreign receipt")
		}
	}
}
