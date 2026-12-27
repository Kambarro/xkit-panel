package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func TestDoctorRequiresFreshRepair(t *testing.T) {
	isolateRestoreLock(t)
	s, owner := newAPITestServer(t)
	t.Setenv("PATH", t.TempDir())
	call := func(body string, login bool, want int) map[string]any {
		t.Helper()
		r := migrationRequest(body)
		r.URL.Path = "/api/doctor/fix"
		if login {
			owner(r)
		}
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("want %d got %d", want, w.Code)
		}
		var d map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &d)
		return d
	}
	call(`{"id":"backup","confirm":true}`, false, 401)
	call(`{"id":"backup"}`, true, 400)
	call(`{"id":"sub","confirm":true,"key":"old"}`, true, 409)
	report := func() string {
		snap := s.checkOnce(func() []DoctorCheck { return []DoctorCheck{{ID: "backup", Status: "warn", Fixable: true}} })
		raw, _ := json.Marshal(snap.Checks[0])
		var d struct {
			Key string `json:"key"`
		}
		if json.Unmarshal(raw, &d) != nil || d.Key == "" {
			t.Fatal("missing repair key")
		}
		return `{"id":"backup","confirm":true,"key":"` + d.Key + `"}`
	}
	old := report()
	fresh := report()
	call(old, true, 409)
	d := call(fresh, true, 202)
	id, _ := d["id"].(string)
	job, _ := d["job_id"].(string)
	if job == "" || id == "" || job == id {
		t.Fatal("missing receipt")
	}
	pollApplyDone(t, id)
	state := migrationJobStatus(id, job)
	if state["kind"] != "doctor" || state["status"] != "error" || state["done"] != true {
		t.Fatal("missing manager reported success", state)
	}
	call(fresh, true, 409)
}
