package panelupdate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestPreviouslySealedWorkerNeedsRefresh(t *testing.T) {
	h := newWorkerHarness(t)
	if err := RecoveryReady(h.cfg); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(h.cfg.Root, "update_worker.py")
	manifest := filepath.Join(h.cfg.Root, "installed.json")
	if err := os.WriteFile(old, []byte("# previous release"), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var seal map[string]string
	if err = json.Unmarshal(raw, &seal); err != nil {
		t.Fatal(err)
	}
	seal["update_worker.py"], err = FileDigest(old)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(seal)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(manifest, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if RecoveryReady(h.cfg) == nil {
		t.Fatal("previously installed worker masks current timeline support")
	}
	original := CurrentBuild()
	defer SetCurrentBuild(original)
	SetCurrentBuild(BuildInfo{Channel: "dev", Version: "2.1.5-dev.1"})
	if RecoveryReady(h.cfg) == nil {
		t.Fatal("DEV accepted an unknown re-sealed worker")
	}
	SetCurrentBuild(original)
	if err = InstallRecovery(h.cfg, nativeFixture(t, "old"), "fixture key"); err != nil {
		t.Fatal(err)
	}
	if err = RecoveryReady(h.cfg); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateTimeline(t *testing.T) {
	for _, fail := range []bool{false, true} {
		h := newWorkerHarness(t)
		if fail {
			t.Setenv("H_FAIL_NEWSTART", "1")
		}
		out, err := h.run(h.job("dev"))
		if (err != nil) != fail {
			t.Fatalf("worker: %v %s", err, out)
		}
		data, err := os.ReadFile(h.cfg.Result)
		if err != nil {
			t.Fatal(err)
		}
		var r struct {
			Steps []struct {
				Name  string
				State string
				MS    *int64 `json:"duration_ms"`
			}
		}
		if err = json.Unmarshal(data, &r); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, step := range r.Steps {
			if step.MS == nil || *step.MS < 0 {
				t.Fatal("missing duration")
			}
			got = append(got, step.Name+":"+step.State)
		}
		want := []string{"prepare:done", "backup:done", "database:done", "stop:done", "snapshot:done", "replace:done"}
		if fail {
			want = append(want, "start:failed", "rollback:done")
		} else {
			want = append(want, "start:done", "health:done")
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("timeline %v, want %v", got, want)
		}
	}
}
