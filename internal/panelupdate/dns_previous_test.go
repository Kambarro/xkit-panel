package panelupdate

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// Run with the verified previous MAIN in a private mount and network namespace.
func TestDNSPreviousRecovery(t *testing.T) {
	previous := os.Getenv("XKIT_TEST_PREVIOUS_MAIN")
	if previous == "" {
		t.Skip("requires verified previous MAIN")
	}
	h := newWorkerHarness(t)
	cfg := h.cfg
	cfg.Root = t.TempDir()
	cfg.DB = filepath.Join(t.TempDir(), "panel.db")
	cfg.Result = ""
	cfg.Files = nil
	cfg = cfg.Defaults()
	for _, path := range cfg.Files {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Skipf("requires isolated %s", path)
		}
	}
	h.cfg = cfg
	if out, e := exec.Command(previous, "--install-recovery", "--root", cfg.Root, "--bin", cfg.Bin, "--db", cfg.DB, "--health-url", cfg.HealthURL, "--service", cfg.Service).CombinedOutput(); e != nil {
		t.Fatalf("fixture: %v %s", e, out)
	}
	seal := filepath.Join(cfg.Root, "installed.json")
	before, err := FileDigest(seal)
	if err != nil {
		t.Fatal(err)
	}
	old := CurrentBuild()
	defer SetCurrentBuild(old)
	SetCurrentBuild(BuildInfo{Channel: "dev", Version: "2.1.5-dev.1"})
	if err = RecoveryReady(cfg); err != nil {
		t.Fatalf("verified previous worker not recognized: %v", err)
	}
	if err = BackupBinary(nativeFixture(t, "dev"), cfg.Bin); err != nil {
		t.Fatal(err)
	}
	// The previous release requires the same panel migration checkpoint.
	st, err := OpenPanelStore(cfg.DB, "2.1.4")
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	h.prepareDNSStop("unverified")
	target, err := InspectBuild(previous)
	if err != nil || target.Channel != "main" || target.Dirty {
		t.Fatal(target, err)
	}
	sum, err := FileDigest(previous)
	if err != nil {
		t.Fatal(err)
	}
	plan := JobPlan{Candidate: previous, Tag: target.Version, Channel: "main", SHA256: sum, Timeout: 3}
	launch := LaunchWorker
	defer func() { LaunchWorker = launch }()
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
	if _, err = StartJob(cfg, plan); err == nil {
		t.Fatal("previous MAIN accepted late unverified state")
	}
	h.assertDNSStopRejected()
	t.Setenv("H_DNS_STOP", "")
	st, err = store.Open(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.DB().Exec(`UPDATE nodes SET health='alive'`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if _, err = StartJob(cfg, plan); err != nil {
		t.Fatal(err)
	}
	if got, e := FileDigest(cfg.Bin); e != nil || got != sum {
		t.Fatal("wrong MAIN", e)
	}
	baseline := filepath.Join(filepath.Dir(cfg.DB), "stable-baseline")
	if err = CreateSnapshot(SnapshotSpec{BinPath: cfg.Bin, DBPath: cfg.DB, Dir: baseline, Build: target, ConfigFiles: cfg.Files}); err != nil {
		t.Fatal(err)
	}
	if err = BackupBinary(nativeFixture(t, "dev"), cfg.Bin); err != nil {
		t.Fatal(err)
	}
	h.prepareDNSStop("pending")
	if err = RecoverOffline(cfg.Root); err == nil {
		t.Fatal("guarded offline accepted a late vote")
	}
	h.assertDNSStopRejected()
	t.Setenv("H_DNS_STOP", "")
	if err = os.Remove(cfg.Bin); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(h.state, []byte("inactive"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = RecoverOffline(cfg.Root); err == nil {
		t.Fatal("guarded offline ignored a pending vote without a primary")
	}
	if _, err = os.Stat(cfg.Bin); !os.IsNotExist(err) {
		t.Fatal("binary appeared after refusal")
	}
	st, err = store.Open(cfg.DB)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.DB().Exec(`DELETE FROM settings WHERE key='exit_dns_decision_v1:'`); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if err = RecoverOffline(cfg.Root); err != nil {
		t.Fatal(err)
	}
	if got, e := FileDigest(cfg.Bin); e != nil || got != sum {
		t.Fatal("wrong MAIN after offline recovery", e)
	}
	if got, e := FileDigest(seal); e != nil || got != before || RecoveryReady(cfg) != nil {
		t.Fatal("previous recovery changed", e)
	}
	SetCurrentBuild(target)
	if RecoveryReady(cfg) == nil {
		t.Fatal("MAIN should require its own worker")
	}
	t.Logf("verified previous MAIN %s; clean return succeeded without rewriting Recovery", target.Version)
}
