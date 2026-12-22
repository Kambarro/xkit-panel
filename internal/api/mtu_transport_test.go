package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNodeMTUReceipt(t *testing.T) {
	s, st, _ := setupMTUApplyTest(t, 1340)
	const id = "node-mtu"
	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.setNodeMTU(w, httptest.NewRequest("POST", "/api/nodes/mtu", strings.NewReader(body)))
		if w.Code == 202 {
			pollApplyDone(t, id)
		}
		return w
	}
	var prev string
	for range 2 {
		rec := post(`{"id":"node-mtu","mtu":1340,"transport":"ws-tls"}`)
		var d struct {
			Job string `json:"job_id"`
		}
		if rec.Code != 202 || json.Unmarshal(rec.Body.Bytes(), &d) != nil || d.Job == "" || d.Job == id || d.Job == prev {
			t.Fatalf("no unique receipt: %d", rec.Code)
		}
		if migrationJobStatus(id, prev)["status"] != "unknown" {
			t.Fatal("previous job still confirms a result")
		}
		result := migrationJobStatus(id, d.Job)
		if result["kind"] != "mtu" || result["status"] != "applied" || result["done"] != true || result["mtu"] != 1340 || result["transport"] != "ws-tls" {
			t.Fatal("wrong final receipt")
		}
		prev = d.Job
	}
	if w := post(`{"id":"node-mtu","mtu":1360,"transport":"awg"}`); w.Code != 409 || st.NodeMTU(id) != 1340 {
		t.Fatal("changed transport was not rejected")
	}
	if w := post(`{"id":"node-mtu","transport":"ws-tls"}`); w.Code != 400 {
		t.Fatal("omitted value silently reset")
	}
}

func TestNodeMTUUnsupported(t *testing.T) {
	s, st, _ := setupMTUApplyTest(t, 1340)
	for _, tr := range []string{"hy2", "hysteria2", "unknown"} {
		if _, err := st.DB().Exec(`UPDATE nodes SET tunnel=? WHERE id='node-mtu'`, tr); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		s.setNodeMTU(rec, httptest.NewRequest("POST", "/api/nodes/mtu", strings.NewReader(`{"id":"node-mtu","mtu":1340}`)))
		if rec.Code == 202 {
			pollApplyDone(t, "node-mtu")
		}
		if rec.Code != 409 || st.NodeMTU("node-mtu") != 1280 {
			t.Fatalf("%s: request accepted: %d", tr, rec.Code)
		}
	}
}
