package restore

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kambarro/xkit-panel/internal/store"
)

// A multi-unit start can start Xray and still fail to start the panel. Recovery
// must quiesce again before replacing any DB/config that the started unit uses.
type partialRestartRunner struct {
	*FakeServiceRunner
	t             *testing.T
	dbPath        string
	starts, stops int
}

func (s *partialRestartRunner) Stop(names ...string) error {
	s.stops++
	if s.stops == 2 {
		db, err := store.Open(s.dbPath)
		if err != nil {
			s.t.Fatal(err)
		}
		var n int
		err = db.DB().QueryRow(`SELECT COUNT(*) FROM clients`).Scan(&n)
		db.Close()
		if err != nil {
			s.t.Fatal(err)
		}
		if n != 1 {
			s.t.Errorf("DB was overwritten before recovery quiesce: archived clients=%d, want 1", n)
		}
	}
	return s.FakeServiceRunner.Stop(names...)
}

func (s *partialRestartRunner) Start(names ...string) error {
	s.starts++
	if s.starts == 1 {
		s.Active["xray"] = true
		return errors.New("panel start failed after Xray started")
	}
	return s.FakeServiceRunner.Start(names...)
}

type brokenStatus struct{}

func (brokenStatus) Write(string, string) error { return errors.New("status storage unavailable") }

func TestFileStatusWriterCarriesUnitAcrossProgress(t *testing.T) {
	writer := FileStatusWriter{Path: filepath.Join(t.TempDir(), "status.json"), Unit: "xkit-restore-123.service"}
	for _, state := range []string{"running", "done", "error"} {
		if err := writer.Write(state, "progress"); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(writer.Path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), "xkit-restore-123.service") {
			t.Errorf("unit identity lost for %s: %s", state, data)
		}
	}
}

func TestFileStatusWriterReplacesAtomically(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status.json")
	writer := FileStatusWriter{Path: path}
	if err := writer.Write("running", "old complete document"); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if err := writer.Write("done", "new complete document"); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "old complete document") {
		t.Errorf("concurrent reader's inode was overwritten: %s", data)
	}
}

type deniedProbeRunner struct{ *FakeServiceRunner }

func (s deniedProbeRunner) IsActive(string) (bool, error) {
	return false, errors.New("service probe denied")
}

func TestApplyProbeFailureDoesNotStopServices(t *testing.T) {
	deps, fake, _ := makeDeps(t, t.TempDir())
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "", 0)
	data, err := os.ReadFile(deps.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	deps.Services = deniedProbeRunner{fake}
	err = Apply(buildStdArchive(t, deps, data, false), deps)
	if err == nil || !strings.Contains(err.Error(), "service probe denied") {
		t.Errorf("lost service state uncertainty: %v", err)
	}
	if len(fake.Stopped) != 0 {
		t.Errorf("stopped services without knowing their original state: %v", fake.Stopped)
	}
}

func TestApplyStatusFailureDoesNotStopServices(t *testing.T) {
	deps, fake, _ := makeDeps(t, t.TempDir())
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "", 0)
	data, err := os.ReadFile(deps.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	deps.Status = brokenStatus{}
	err = Apply(buildStdArchive(t, deps, data, false), deps)
	if err == nil {
		t.Error("reported success while unable to publish any restore status")
	}
	if len(fake.Stopped) != 0 {
		t.Errorf("stopped services without a working status channel: %v", fake.Stopped)
	}
}

func TestApplyReportsRecoveryStartFailureAfterStopFailure(t *testing.T) {
	deps, fake, _ := makeDeps(t, t.TempDir())
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "", 0)
	data, err := os.ReadFile(deps.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	fake.StopErr = errors.New("stop partially failed")
	fake.StartErr = errors.New("original service recovery failed")
	err = Apply(buildStdArchive(t, deps, data, false), deps)
	if err == nil || !strings.Contains(err.Error(), fake.StopErr.Error()) || !strings.Contains(err.Error(), fake.StartErr.Error()) {
		t.Errorf("forward/recovery errors must both be visible: %v", err)
	}
}

func TestApplySnapshotFailureDoesNotStopServices(t *testing.T) {
	deps, fake, _ := makeDeps(t, t.TempDir())
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "", 0)
	data, err := os.ReadFile(deps.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	archive := buildStdArchive(t, deps, data, false)
	// A nonempty directory cannot be replaced by the durable safety DB.
	blocker := deps.DBPath + ".restore-safety"
	if err := os.Mkdir(blocker, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocker, "keep"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Apply(archive, deps); err == nil {
		t.Fatal("snapshot failure was accepted")
	}
	if len(fake.Stopped) != 0 {
		t.Errorf("services stopped without a usable safety snapshot: %v", fake.Stopped)
	}
}

func TestApplyQuiescesPartialRestartBeforeRollback(t *testing.T) {
	deps, fake, _ := makeDeps(t, t.TempDir())
	seedPanelDB(t, deps.DBPath, "CURRENT_HASH", "current-session", 0)
	archiveDB := filepath.Join(t.TempDir(), "archive.db")
	seedPanelDB(t, archiveDB, "ARCHIVE_HASH", "", 1)
	data, err := os.ReadFile(archiveDB)
	if err != nil {
		t.Fatal(err)
	}
	archive := buildStdArchive(t, deps, data, true)
	runner := &partialRestartRunner{FakeServiceRunner: fake, t: t, dbPath: deps.DBPath}
	deps.Services = runner
	err = Apply(archive, deps)
	if err == nil || !strings.Contains(err.Error(), "panel start failed") {
		t.Fatalf("missing original failure: %v", err)
	}
	if runner.stops != 2 {
		t.Errorf("stop calls=%d, want initial stop and recovery stop", runner.stops)
	}
	if sessionCount(t, deps.DBPath) != 1 {
		t.Error("original DB was not recovered")
	}
	if !fake.Active["xray"] || !fake.Active["xkit-panel"] {
		t.Errorf("original service state not recovered: %v", fake.Active)
	}
}
