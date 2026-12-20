package panelupdate

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func storageFixture(t *testing.T) (StoragePaths, []string) {
	t.Helper()
	spec, _ := snapshotFixture(t)
	base := filepath.Dir(spec.DBPath)
	paths := StoragePaths{DB: spec.DBPath, Temp: t.TempDir(), Dev: true}
	spec.Dir = filepath.Join(base, "stable-baseline")
	if err := CreateSnapshot(spec); err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for i := 1; i <= 4; i++ {
		id := fmt.Sprintf("panel-%d", i)
		d := filepath.Join(base, "update-jobs", id)
		dirs = append(dirs, d)
		spec.Dir = filepath.Join(d, "previous-state")
		if err := CreateSnapshot(spec); err != nil {
			t.Fatal(err)
		}
		if err := CreateSnapshot(spec); err != nil {
			t.Fatal(err)
		}
		tag := fmt.Sprintf("2.0.2-dev.%d", i)
		plan := JobPlan{ID: id, Tag: tag, Channel: "dev", Candidate: filepath.Join(d, "candidate"), StatusPath: filepath.Join(d, "status.json")}
		if err := BackupBinary(spec.BinPath, plan.Candidate); err != nil {
			t.Fatal(err)
		}
		plan.SHA256, _ = FileDigest(plan.Candidate)
		if i == 1 {
			dir := filepath.Join(paths.Temp, "xkit-panel-update-123")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			plan.Download = filepath.Join(dir, "xkit-panel-linux-64")
			if err := BackupBinary(spec.BinPath, plan.Download); err != nil {
				t.Fatal(err)
			}
		}
		putStorageJSON(t, filepath.Join(d, "plan.json"), plan)
		putStorageJSON(t, plan.StatusPath, UpdateResult{JobID: id, Status: "applied", TargetVersion: tag, PreviousVersion: spec.Build.Version, Version: tag, Channel: "dev"})
		ts := time.Now().Add(time.Duration(i-10) * 24 * time.Hour)
		if err := os.Chtimes(plan.StatusPath, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	return paths, dirs
}
func putStorageJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

// Exercise the real on-disk worker format, not just synthesized status JSON.
func TestStorageIndependentWorker(t *testing.T) {
	h := newWorkerHarness(t)
	job := h.job("dev")
	job.ID = "panel-1234567"
	base := filepath.Dir(h.cfg.DB)
	dir := filepath.Join(base, "update-jobs", job.ID)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	job.StatusPath = filepath.Join(dir, "status.json")
	target := filepath.Join(dir, "candidate")
	if err := BackupBinary(job.Candidate, target); err != nil {
		t.Fatal(err)
	}
	job.Candidate = target
	if out, err := h.run(job); err != nil {
		t.Fatal(err, out)
	}
	p := StoragePaths{DB: h.cfg.DB, Dev: true, Temp: t.TempDir()}
	now := time.Now().Add(48 * time.Hour)
	r, err := p.Plan(t.Context(), 2, 24, now)
	if err != nil || r.Blocked != "" || r.Token == "" {
		t.Fatal(err, r.Blocked, r.History)
	}
	if _, err = p.Clean(t.Context(), 2, 24, now, r.Token); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(dir, "previous-state"), filepath.Join(base, "stable-baseline")} {
		if _, err := VerifySnapshot(d); err != nil {
			t.Fatal(err)
		}
	}
	if h.current().Channel != "dev" {
		t.Fatal("installed build changed")
	}
}

func TestStorageOrphanAndRetry(t *testing.T) {
	for _, mode := range []string{"orphan", "marker", "bad-marker"} {
		t.Run(mode, func(t *testing.T) {
			p, dirs := storageFixture(t)
			now := time.Now()
			ctx := t.Context()
			orphan := filepath.Join(filepath.Dir(dirs[0]), "panel-999")
			if mode == "orphan" {
				if err := os.Mkdir(orphan, 0700); err != nil {
					t.Fatal(err)
				}
				putStorageJSON(t, filepath.Join(orphan, "candidate"), "keep")
			} else {
				var job JobPlan
				if _, err := storageJSON(filepath.Join(dirs[0], "plan.json"), &job); err != nil {
					t.Fatal(err)
				}
				if mode == "bad-marker" {
					job.SHA256 = "invalid"
				}
				putStorageJSON(t, filepath.Join(dirs[0], "archived.json"), job.SHA256)
			}
			r, err := p.Plan(ctx, 2, 24, now)
			if mode == "bad-marker" {
				if err == nil && r.Token != "" {
					t.Fatal("wrong marker accepted")
				}
				return
			}
			if err != nil || r.Blocked != "" || r.Token == "" {
				t.Fatal(err, r.Blocked)
			}
			if _, err = p.Clean(ctx, 2, 24, now, r.Token); err != nil {
				t.Fatal(err)
			}
			if mode == "orphan" {
				if _, err = os.Stat(filepath.Join(orphan, "candidate")); err != nil {
					t.Fatal(err)
				}
			}
			after, err := p.Plan(ctx, 2, 24, now)
			if err != nil || after.Token != "" || after.Blocked != "" {
				t.Fatal("not converged", err, after.Blocked)
			}
		})
	}
}

func TestStorageInterruptedSnapshot(t *testing.T) {
	p, dirs := storageFixture(t)
	now := time.Now()
	ctx := t.Context()
	r, err := p.scan(ctx, 2, 24, now, true)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range r.markers {
		putStorageJSON(t, name, value)
	}
	dir := filepath.Join(dirs[0], "previous-state")
	if err = os.Remove(filepath.Join(dir, "xkit-panel")); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(dir, "manual.bak")
	putStorageJSON(t, extra, "protected")
	if _, err = p.Plan(ctx, 2, 24, now); err == nil {
		t.Fatal("unknown file accepted")
	}
	if err = os.Rename(extra, filepath.Join(dirs[0], "manual.bak")); err != nil {
		t.Fatal(err)
	}
	retry, err := p.Plan(ctx, 2, 24, now)
	if err != nil || retry.Token == "" {
		t.Fatal(err, retry.Blocked)
	}
	if _, err = p.Clean(ctx, 2, 24, now, r.Token); err == nil {
		t.Fatal("stale token accepted")
	}
	if _, err = p.Clean(ctx, 2, 24, now, retry.Token); err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs[2:] {
		if _, err = VerifySnapshot(filepath.Join(d, "previous-state")); err != nil {
			t.Fatal(err)
		}
	}
	after, err := p.Plan(ctx, 2, 24, now)
	if err != nil || after.Token != "" || !after.History[3].Archived {
		t.Fatal(err, after.Blocked)
	}
}

func TestStorageAgeAndUnknownDownloads(t *testing.T) {
	p, dirs := storageFixture(t)
	ctx := context.Background()
	now := time.Now()
	for _, d := range dirs {
		if err := os.Chtimes(filepath.Join(d, "status.json"), now, now); err != nil {
			t.Fatal(err)
		}
	}
	legacy := filepath.Join(p.Temp, "xkit-panel-update-541")
	if err := os.Mkdir(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(legacy, "xkit-panel-linux-64")
	if err := BackupBinary(filepath.Join(dirs[0], "candidate"), other); err != nil {
		t.Fatal(err)
	}
	plan, err := p.Plan(ctx, 2, 24, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Clean(ctx, 2, 24, now, plan.Token); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(other); err != nil {
		t.Fatal("untracked temp removed")
	}
	for _, d := range dirs {
		snap, _ := filepath.Glob(filepath.Join(d, "previous-state*"))
		if len(snap) != 2 {
			t.Fatal("young snapshot removed")
		}
	}
}

func TestStorageFailClosed(t *testing.T) {
	p, dirs := storageFixture(t)
	ctx := context.Background()
	now := time.Now()
	original := filepath.Join(dirs[0], "candidate")
	safe := filepath.Join(dirs[0], "manual.bak")
	if err := os.WriteFile(safe, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	initial, err := p.Plan(ctx, 2, 24, now)
	if err != nil || initial.Token == "" {
		t.Fatal(initial, err)
	}
	rejected := func() {
		t.Helper()
		if _, err := p.Clean(ctx, 2, 24, now, initial.Token); err == nil {
			t.Fatal("unsafe cleanup accepted")
		}
		if _, err := os.Stat(original); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{filepath.Join(dirs[3], "previous-state", "xkit-panel"), filepath.Join(filepath.Dir(p.DB), "stable-baseline", "xkit-panel")} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(name, []byte("corrupt"), 0700); err != nil {
			t.Fatal(err)
		}
		rejected()
		if err = os.WriteFile(name, raw, 0700); err != nil {
			t.Fatal(err)
		}
	}
	victim := filepath.Join(dirs[2], "candidate")
	if err := os.Rename(victim, victim+".safe"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(safe, victim); err != nil {
		t.Fatal(err)
	}
	rejected()
	if err := os.Rename(victim+".safe", victim); err != nil {
		t.Fatal(err)
	}
	putStorageJSON(t, filepath.Join(dirs[1], "status.json"), UpdateResult{JobID: "panel-2", Status: "preparing"})
	rejected()
	putStorageJSON(t, filepath.Join(dirs[1], "status.json"), UpdateResult{JobID: "panel-2", Status: "failed"})
	rejected()
	plan, err := p.Plan(ctx, 2, 24, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Clean(ctx, 2, 24, now, plan.Token); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{safe, filepath.Join(dirs[1], "candidate"), filepath.Join(dirs[1], "previous-state", "panel.db.snapshot")} {
		if _, err := os.Stat(name); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStoragePreviewAndRetention(t *testing.T) {
	p, dirs := storageFixture(t)
	ctx := context.Background()
	now := time.Now()
	report, err := p.Plan(ctx, 2, 24, now)
	if err != nil || report.Reclaimable == 0 || report.Blocked != "" || len(report.History) != 4 {
		t.Fatalf("preview: %+v %v", report, err)
	}
	for _, d := range dirs {
		if _, err := VerifySnapshot(filepath.Join(d, "previous-state")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := p.Clean(ctx, 2, 24, now, "stale"); err == nil {
		t.Fatal("wrong confirmation accepted")
	}
	release, err := AcquireJob(p.DB)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Clean(ctx, 2, 24, now, report.Token)
	release()
	if err == nil {
		t.Fatal("ignored lock")
	}
	var previous int64
	steps := 0
	n, err := p.CleanWithProgress(ctx, 2, 24, now, report.Token, func(freed int64) {
		if freed < previous || freed > report.Reclaimable {
			t.Fatalf("unexpected progress: %d → %d", previous, freed)
		}
		if freed > previous {
			steps++
		}
		previous = freed
	})
	if steps < 2 || previous != n {
		t.Fatal("missing incremental progress", steps, previous, n)
	}
	if err != nil || n != report.Reclaimable {
		t.Fatalf("clean %d vs %d: %v", n, report.Reclaimable, err)
	}
	for i, d := range dirs {
		_, err := os.Stat(filepath.Join(d, "previous-state"))
		if (i < 2) != os.IsNotExist(err) {
			t.Fatal(i, err)
		}
		if _, err := os.Stat(filepath.Join(d, "status.json")); err != nil {
			t.Fatal(err)
		}
		if i >= 2 {
			if _, err := VerifySnapshot(filepath.Join(d, "previous-state")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := VerifySnapshot(filepath.Join(filepath.Dir(p.DB), "stable-baseline")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(p.Temp, "xkit-panel-update-123")); !os.IsNotExist(err) {
		t.Fatal("stale download")
	}
	after, err := p.Plan(ctx, 2, 24, now)
	if err != nil || after.Blocked != "" || after.Reclaimable != 0 || !after.History[3].Archived {
		t.Fatal(after, err)
	}
}
