package api

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

func TestDoctorSecurityRepairAuthorization(t *testing.T) {
	isolateRestoreLock(t)
	s, admin := newAPITestServer(t)
	if err := s.store.UpsertNode(store.Node{ID: "edge", Host: "edge.example.org", Tunnel: "hysteria2", SSHPort: 22, Enabled: true, Port: 443}); err != nil {
		t.Fatal(err)
	}
	release, err := panelUpdateAcquireLock()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	for route, id := range map[string]string{"/api/doctor/repair-ssh": "f2b", "/api/nodes/repair-ufw": "edge"} {
		for _, tc := range []struct {
			name string
			want int
		}{{"anonymous", 401}, {"foreign", 403}, {"key", 403}, {"unconfirmed", 400}, {"unknown", 400}, {"busy", 409}} {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				body := `{"id":"` + id + `","confirm":true}`
				if tc.name == "unconfirmed" {
					body = `{"id":"` + id + `"}`
				}
				if tc.name == "unknown" {
					body = `{"id":"` + id + `","confirm":true,"port":22}`
				}
				r := migrationRequest(body)
				r.URL.Path = route
				if tc.name != "anonymous" {
					admin(r)
				}
				if tc.name == "key" {
					r.Header.Set("Authorization", "Bearer fixture")
				}
				if tc.name == "foreign" {
					r.Header.Set("Origin", "https://other.invalid")
				}
				w := httptest.NewRecorder()
				s.Router().ServeHTTP(w, r)
				if w.Code != tc.want {
					t.Fatalf("got %d %s", w.Code, w.Body)
				}
			})
		}
	}
}

func TestDoctorSecurityRepairReceipt(t *testing.T) {
	isolateRestoreLock(t)
	s, admin := newAPITestServer(t)
	t.Setenv("PATH", t.TempDir())
	for _, tc := range []struct{ route, id, kind string }{{"/api/doctor/repair-ssh", "f2b", "master_f2b"}, {"/api/nodes/repair-ufw", "edge", "node_ufw"}} {
		// A duplicate host must stop the operation before any SSH command.
		for _, id := range []string{"edge", "other"} {
			if err := s.store.UpsertNode(store.Node{ID: id, Host: "edge.example.org", Tunnel: "hysteria2", Port: 443, SSHPort: 22, Enabled: true, Health: "alive"}); err != nil {
				t.Fatal(err)
			}
		}
		r := migrationRequest(`{"id":"` + tc.id + `","confirm":true}`)
		r.URL.Path = tc.route
		admin(r)
		w := httptest.NewRecorder()
		s.Router().ServeHTTP(w, r)
		var a map[string]string
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &a) != nil || a["status"] != "pending" || a["id"] != tc.id || a["job_id"] == "" || a["job_id"] == tc.id {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		pollApplyDone(t, tc.id)
		if d := migrationJobStatus(tc.id, a["job_id"]); d["status"] != "error" || d["done"] != true || d["kind"] != tc.kind || d["error"] == nil {
			t.Fatal(d)
		}
		job, ok := s.startApplyJob(tc.id, tc.kind, func() error { return nil })
		if !ok {
			t.Fatal("still busy")
		}
		pollApplyDone(t, tc.id)
		if d := migrationJobStatus(tc.id, a["job_id"]); d["status"] != "unknown" {
			t.Fatal(d)
		}
		if d := migrationJobStatus(tc.id, job); d["status"] != "applied" || d["done"] != true || d["kind"] != tc.kind {
			t.Fatal(d)
		}
		applyJobsMu.Lock()
		delete(applyJobs, tc.id)
		applyJobsMu.Unlock()
	}
}
