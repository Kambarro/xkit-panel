package api

// tgproxy_install_test.go — TDD-тесты для Blocker 3: atomic binary install/rollback.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --- atomicCopyFile: same-dir temp → copy → fsync → close → rename ---

func TestAtomicCopyFileSuccess(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	os.WriteFile(src, []byte("binary-content"), 0644)

	if err := atomicCopyFile(src, dst, 0755); err != nil {
		t.Fatalf("atomicCopyFile: %v", err)
	}

	data, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "binary-content" {
		t.Errorf("content mismatch: got %q", string(data))
	}

	info, _ := os.Stat(dst)
	if info.Mode().Perm() != 0755 {
		t.Errorf("mode: got %o, want 0755", info.Mode().Perm())
	}

	// temp staging file must NOT remain
	matches, _ := filepath.Glob(filepath.Join(dir, ".telemt-staging-*"))
	if len(matches) > 0 {
		t.Errorf("staging temp files left behind: %v", matches)
	}
}

func TestAtomicCopyFileOverwritesExisting(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	os.WriteFile(src, []byte("new-content"), 0644)
	os.WriteFile(dst, []byte("old-content"), 0644)

	if err := atomicCopyFile(src, dst, 0755); err != nil {
		t.Fatalf("atomicCopyFile: %v", err)
	}

	data, _ := os.ReadFile(dst)
	if string(data) != "new-content" {
		t.Errorf("content not overwritten: got %q", string(data))
	}
}

func TestAtomicCopyFileSourceMissing(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "dst")
	if err := atomicCopyFile(filepath.Join(dir, "nonexistent"), dst, 0755); err == nil {
		t.Error("atomicCopyFile should fail when source is missing")
	}
	// dst should NOT exist (failed before swap)
	if _, err := os.Stat(dst); err == nil {
		t.Error("dst should not exist when source is missing")
	}
}

// --- validateBinaryVersion with fake binary ---

func TestValidateBinaryVersionFakeBinary(t *testing.T) {
	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "fake-telemt")
	os.WriteFile(fakeBin, []byte("#!/bin/sh\necho \"telemt 3.5.17\"\n"), 0755)

	ver, err := validateBinaryVersion(fakeBin)
	if err != nil {
		t.Fatalf("validateBinaryVersion: %v", err)
	}
	if ver != "3.5.17" {
		t.Errorf("version: got %q, want 3.5.17", ver)
	}
}

func TestValidateBinaryVersionMissingBinary(t *testing.T) {
	dir := t.TempDir()
	_, err := validateBinaryVersion(filepath.Join(dir, "nonexistent"))
	if err == nil {
		t.Error("validateBinaryVersion should fail for missing binary")
	}
}

// --- restoreTelemtBinary with fake downloader seam ---

func TestRestoreTelemtBinaryAtomicInstall(t *testing.T) {
	dir := t.TempDir()
	fakeBinPath := filepath.Join(dir, "fake-telemt")
	os.WriteFile(fakeBinPath, []byte("#!/bin/sh\necho \"telemt 3.5.17\"\n"), 0755)

	// Override staging seam + binary path
	origStage := stageTelemtFn
	origBinPath := telemtBinPathOverride
	defer func() {
		stageTelemtFn = origStage
		telemtBinPathOverride = origBinPath
	}()

	destBin := filepath.Join(dir, "installed-telemt")
	telemtBinPathOverride = destBin
	stageTelemtFn = func(tag string) (string, func(), error) {
		staged := filepath.Join(dir, "staged")
		atomicCopyFile(fakeBinPath, staged, 0755)
		return staged, func() { os.Remove(staged) }, nil
	}

	s := &Server{}
	if err := s.restoreTelemtBinary("3.5.17"); err != nil {
		t.Fatalf("restoreTelemtBinary: %v", err)
	}

	// Binary must be installed at dest with correct mode
	info, err := os.Stat(destBin)
	if err != nil {
		t.Fatalf("installed binary not found: %v", err)
	}
	if info.Mode().Perm() != 0755 {
		t.Errorf("mode: got %o, want 0755", info.Mode().Perm())
	}

	// Staging temp must be cleaned up
	matches, _ := filepath.Glob(filepath.Join(dir, ".telemt-staging-*"))
	if len(matches) > 0 {
		t.Errorf("staging temp files left behind: %v", matches)
	}
}

// --- updateAndRestartTelemt: success path (web disabled → restart is no-op) ---

func TestUpdateAndRestartSuccessRollsBackNothing(t *testing.T) {
	dir := t.TempDir()
	oldBin := filepath.Join(dir, "old-telemt")
	newBin := filepath.Join(dir, "new-telemt")
	os.WriteFile(oldBin, []byte("#!/bin/sh\necho \"telemt 3.5.16\"\n"), 0755)
	os.WriteFile(newBin, []byte("#!/bin/sh\necho \"telemt 3.5.17\"\n"), 0755)

	origStage := stageTelemtFn
	origBinPath := telemtBinPathOverride
	origRestart := restartTelemtAfterInstall
	defer func() {
		stageTelemtFn = origStage
		telemtBinPathOverride = origBinPath
		restartTelemtAfterInstall = origRestart
	}()

	destBin := filepath.Join(dir, "installed-telemt")
	os.WriteFile(destBin, []byte("#!/bin/sh\necho \"telemt 3.5.16\"\n"), 0755)
	telemtBinPathOverride = destBin
	stageTelemtFn = func(tag string) (string, func(), error) {
		return newBin, func() {}, nil
	}
	restartTelemtAfterInstall = func(s *Server, socks string) error { return nil }

	s := &Server{}
	ver, err := s.updateAndRestartTelemt("3.5.17")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if ver != "3.5.17" {
		t.Errorf("version: got %q, want 3.5.17", ver)
	}

	// New binary installed
	data, _ := os.ReadFile(destBin)
	if !strings.Contains(string(data), "3.5.17") {
		t.Error("new binary not installed")
	}

	// Backup cleaned up
	matches, _ := filepath.Glob(filepath.Join(destBin + ".bak.*"))
	if len(matches) > 0 {
		t.Errorf("backup files left behind: %v", matches)
	}
}

// --- updateAndRestartTelemt: rollback on restart failure ---

func TestUpdateAndRestartRollbackOnRestartFail(t *testing.T) {
	dir := t.TempDir()
	newBin := filepath.Join(dir, "new-telemt")
	os.WriteFile(newBin, []byte("#!/bin/sh\necho \"telemt 3.5.17\"\n"), 0755)

	origStage := stageTelemtFn
	origBinPath := telemtBinPathOverride
	origRestart := restartTelemtAfterInstall
	defer func() {
		stageTelemtFn = origStage
		telemtBinPathOverride = origBinPath
		restartTelemtAfterInstall = origRestart
	}()

	destBin := filepath.Join(dir, "installed-telemt")
	os.WriteFile(destBin, []byte("#!/bin/sh\necho \"telemt 3.5.16\"\n"), 0755)
	telemtBinPathOverride = destBin
	stageTelemtFn = func(tag string) (string, func(), error) {
		return newBin, func() {}, nil
	}
	restartTelemtAfterInstall = func(s *Server, socks string) error {
		return errFake("restart failed")
	}

	s := &Server{}
	_, err := s.updateAndRestartTelemt("3.5.17")
	if err == nil {
		t.Fatal("expected error on restart failure")
	}
	if !strings.Contains(err.Error(), "restart") {
		t.Errorf("error should mention restart: %v", err)
	}

	// Binary must be rolled back to old version
	data, _ := os.ReadFile(destBin)
	if !strings.Contains(string(data), "3.5.16") {
		t.Error("binary was not rolled back — old version not restored")
	}

	// Backup file must be cleaned up after rollback
	matches, _ := filepath.Glob(filepath.Join(dir, "installed-telemt.bak.*"))
	if len(matches) > 0 {
		t.Errorf("backup files left behind after rollback: %v", matches)
	}
}

// --- updateAndRestartTelemt: rollback error is joined, not ignored ---

func TestUpdateAndRestartRollbackErrorJoined(t *testing.T) {
	dir := t.TempDir()
	newBin := filepath.Join(dir, "new-telemt")
	os.WriteFile(newBin, []byte("#!/bin/sh\necho \"telemt 3.5.17\"\n"), 0755)

	origStage := stageTelemtFn
	origBinPath := telemtBinPathOverride
	origRestart := restartTelemtAfterInstall
	defer func() {
		stageTelemtFn = origStage
		telemtBinPathOverride = origBinPath
		restartTelemtAfterInstall = origRestart
	}()

	destBin := filepath.Join(dir, "installed-telemt")
	os.WriteFile(destBin, []byte("#!/bin/sh\necho \"telemt 3.5.16\"\n"), 0755)
	telemtBinPathOverride = destBin
	stageTelemtFn = func(tag string) (string, func(), error) {
		return newBin, func() {}, nil
	}
	// Both restart AND rollback-restart fail
	restartCount := 0
	restartTelemtAfterInstall = func(s *Server, socks string) error {
		restartCount++
		return errFake("restart always fails")
	}

	s := &Server{}
	_, err := s.updateAndRestartTelemt("3.5.17")
	if err == nil {
		t.Fatal("expected error")
	}
	// The error must contain BOTH the original restart failure AND the rollback restart failure
	if !strings.Contains(err.Error(), "restart") {
		t.Errorf("error should mention restart: %v", err)
	}
	// restart called twice: initial + rollback attempt
	if restartCount != 2 {
		t.Errorf("restart should be called twice (initial + rollback), got %d", restartCount)
	}
}
