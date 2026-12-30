package panelupdate

import (
	"encoding/json"
	"github.com/kambarro/xkit-panel/internal/store"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// Release gate: use the actual signed main tool, not a relabelled dev worker.
func TestDevTransitionFrom193(t *testing.T) {
	root := os.Getenv("XKIT_TRANSITION_FIXTURES")
	if root == "" {
		t.Skip("requires verified release assets; run scripts/test-dev-transition.sh")
	}
	h := newWorkerHarness(t)
	original := CurrentBuild()
	defer SetCurrentBuild(original)
	SetCurrentBuild(BuildInfo{Channel: "dev", Version: "2.0.2-dev.5"})
	cfg := h.cfg
	cfg.Result = filepath.Join(filepath.Dir(cfg.DB), "update-result.json")
	cfg.Files = nil
	cfg = cfg.Defaults()
	for _, name := range cfg.Files {
		if _, err := os.Stat(name); !os.IsNotExist(err) {
			t.Fatalf("release gate requires an isolated host without %s", name)
		}
	}
	asset := func(v string) string { return filepath.Join(root, v, "xkit-panel-linux-64") }
	main := asset("v1.9.3")
	if out, err := exec.Command(main, "--install-recovery", "--root", cfg.Root, "--bin", cfg.Bin, "--db", cfg.DB, "--health-url", cfg.HealthURL, "--service", cfg.Service).CombinedOutput(); err != nil {
		t.Fatalf("install main recovery: %v %s", err, out)
	}
	if err := BackupBinary(main, cfg.Bin); err != nil {
		t.Fatal(err)
	}
	// Rewind only the disposable fixture to the 1.9.3 schema. Each simulated
	// successful startup below applies the migrations of the corresponding build.
	db, err := store.Open(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	migration, err := os.ReadFile("../store/migrations/048_quota_period.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.DB().Exec(`DROP TABLE quota_period; ALTER TABLE nodes DROP COLUMN billing_threshold; ALTER TABLE metric_samples DROP COLUMN disk_used_gb; ALTER TABLE metric_samples DROP COLUMN disk_total_gb;`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := exec.Command(main, "--check-db", cfg.DB).Run(); err != nil {
		t.Fatal(err)
	}
	if err := RecoveryReady(cfg); err != nil {
		t.Fatalf("verified 1.9.3 recovery rejected: %v", err)
	}
	SetCurrentBuild(BuildInfo{Channel: "main", Version: "1.9.5"})
	if RecoveryReady(cfg) == nil {
		t.Fatal("legacy exception leaked into main")
	}
	SetCurrentBuild(BuildInfo{Channel: "dev", Version: "2.0.2-dev.5"})
	wrong := cfg
	wrong.Service = "unrelated"
	if RecoveryReady(wrong) == nil {
		t.Fatal("mismatched service accepted")
	}
	seal := filepath.Join(cfg.Root, "installed.json")
	before, err := FileDigest(seal)
	if err != nil {
		t.Fatal(err)
	}
	// Keep this test local. Never run a real systemd service.
	old := LaunchWorker
	defer func() { LaunchWorker = old }()
	LaunchWorker = func(args ...string) error {
		i := slices.Index(args, "python3")
		if i < 0 {
			t.Fatal("missing python worker")
		}
		out, e := exec.Command("python3", args[i+1:]...).CombinedOutput()
		if e != nil {
			t.Logf("transaction: %s", out)
		}
		return e
	}
	run := func(v string, fail bool) {
		t.Helper()
		candidate := asset(v)
		sum, e := FileDigest(candidate)
		if e != nil {
			t.Fatal(e)
		}
		info, e := InspectBuild(candidate)
		if e != nil {
			t.Fatal(e)
		}
		if v == "candidate" {
			_, e = StartDevBridge(cfg, candidate, sum)
		} else {
			_, e = StartJob(cfg, JobPlan{Candidate: candidate, Tag: info.Version, Channel: "dev", SHA256: sum, Timeout: 3})
		}
		if (e != nil) != fail {
			t.Fatalf("%s: %v", v, e)
		}
		data, err := os.ReadFile(cfg.Result)
		if err != nil {
			t.Fatal(err)
		}
		var r UpdateResult
		if err = json.Unmarshal(data, &r); err != nil {
			t.Fatal(err)
		}
		if !fail && (r.Status != "applied" || h.current().Version != info.Version) {
			t.Fatal(r)
		}
		if fail && r.Status != "rolled_back" {
			t.Fatal(r)
		}
		t.Logf("%s → %s: %s", v, h.current().Version, r.Status)
	}
	run("v2.0.2-dev.3", false)
	if out, e := exec.Command("python3", "-c", `import sqlite3,sys;sqlite3.connect(sys.argv[1]).executescript(sys.argv[2])`, cfg.DB, string(migration)).CombinedOutput(); e != nil {
		t.Fatalf("dev.3 schema %v %s", e, out)
	}
	if err := exec.Command(cfg.Bin, "--check-db", cfg.DB).Run(); err != nil {
		t.Fatal(err)
	}
	baseline := filepath.Join(filepath.Dir(cfg.DB), "stable-baseline", "manifest.json")
	saved, err := FileDigest(baseline)
	if err != nil {
		t.Fatal(err)
	}
	if err := InstallRecovery(cfg, cfg.Bin, "denied"); err == nil {
		t.Fatal("dev replaced recovery")
	}
	if _, err := StartDevBridge(cfg, asset("candidate"), "invalid"); err == nil {
		t.Fatal("unverified candidate accepted")
	}
	run("candidate", false)
	if _, err := StartDevBridge(cfg, asset("candidate"), "invalid"); err == nil {
		t.Fatal("bridge applied twice")
	}
	db, err = store.Open(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	run("next", false)
	t.Setenv("H_FAIL_VERSION", "2.0.2-dev.7")
	run("broken", true)
	if h.current().Version != "2.0.2-dev.6" {
		t.Fatal("rollback failed")
	}
	if got, e := FileDigest(baseline); e != nil || got != saved {
		t.Fatal("stable baseline changed")
	}
	if got, e := FileDigest(seal); e != nil || got != before {
		t.Fatal("main recovery changed")
	}
	if err := RecoveryReady(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.Root, "update_worker.py"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if RecoveryReady(cfg) == nil {
		t.Fatal("damaged main worker accepted")
	}
}
