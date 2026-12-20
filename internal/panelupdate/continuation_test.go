package panelupdate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifiedContinuation(t *testing.T) {
	d := t.TempDir()
	id := "panel-12345"
	dir := filepath.Join(d, "update-jobs", id)
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	db := filepath.Join(d, "db")
	result := filepath.Join(d, "result.json")
	build := BuildInfo{Version: "2.1.0", Channel: "main", Commit: "commit", Protocol: 1}
	executable, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	sum, e := FileDigest(executable)
	if e != nil {
		t.Fatal(e)
	}
	status := UpdateResult{JobID: id, Status: "applied", TargetVersion: build.Version, Version: build.Version, Channel: "main", Commit: build.Commit}
	plan := JobPlan{ID: id, Channel: "main", Tag: build.Version, Candidate: filepath.Join(dir, "candidate"), StatusPath: filepath.Join(dir, "status.json"), SHA256: sum, RouteTarget: "2.1.2"}
	put := func(path string, data any) {
		b, e := json.Marshal(data)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	put(plan.StatusPath, status)
	put(filepath.Join(dir, "plan.json"), plan)
	put(result, status)
	if e := VerifyContinuation(db, result, id, plan.RouteTarget, build); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []string{"rollback", "unrelated-job", "wrong-build", "wrong-target", "wrong-binary", "unsafe-id", "unconfirmed"} {
		t.Run(tc, func(t *testing.T) {
			r, p, b, job, target := status, plan, build, id, plan.RouteTarget
			switch tc {
			case "rollback":
				r.Status = "rolled_back"
			case "unrelated-job":
				r.JobID = "panel-123"
			case "wrong-build":
				b.Commit = "other"
			case "wrong-target":
				target = "2.1.3"
			case "wrong-binary":
				p.SHA256 = string(make([]byte, 64))
			case "unsafe-id":
				job = "../" + id
			case "unconfirmed":
				r.Status = "installing"
			}
			put(result, r)
			put(filepath.Join(dir, "plan.json"), p)
			if e := VerifyContinuation(db, result, job, target, b); e == nil {
				t.Fatal("unconfirmed continuation accepted")
			}
		})
	}
}