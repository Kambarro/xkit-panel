package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// =====================================================================
// Cycle E: systemdRunner.IsActive — distinguish inactive/failed from DBus errors
// =====================================================================

// systemctl is-active exit codes: 0=active, 3=inactive, 4=failed. Exit 3/4 =
// "not running" (легитимно, не ошибка). Прочие ошибки (DBus/permission/tool
// missing) — propagated, не глотаются как inactive.

func TestInterpretIsActiveActive(t *testing.T) {
	active, err := interpretIsActive([]byte("active\n"), nil)
	if !active || err != nil {
		t.Errorf("active output: active=%v err=%v, want true/nil", active, err)
	}
}

func TestInterpretIsActiveInactiveExit3(t *testing.T) {
	out, err := exec.Command("sh", "-c", "echo inactive; exit 3").Output()
	active, rerr := interpretIsActive(out, err)
	if active {
		t.Error("exit 3 (inactive): active=true, want false")
	}
	if rerr != nil {
		t.Errorf("exit 3 (inactive): err=%v, want nil (not propagated)", rerr)
	}
}

func TestInterpretIsActiveFailedExit4(t *testing.T) {
	out, err := exec.Command("sh", "-c", "echo failed; exit 4").Output()
	active, rerr := interpretIsActive(out, err)
	if active {
		t.Error("exit 4 (failed): active=true, want false")
	}
	if rerr != nil {
		t.Errorf("exit 4 (failed): err=%v, want nil (failed is not-active, not propagated)", rerr)
	}
}

func TestInterpretIsActiveDBusErrorPropagated(t *testing.T) {
	// missing tool → not *exec.ExitError → DBus/permission/tool-missing class.
	// MUST propagate (прежний код глотал любую ошибку как inactive).
	_, err := exec.Command("nonexistent-binary-xyz-123").Output()
	active, rerr := interpretIsActive(nil, err)
	if active {
		t.Error("missing tool: active=true, want false")
	}
	if rerr == nil {
		t.Error("missing tool: err=nil, want non-nil (DBus/tool error must propagate)")
	}
}

func TestInterpretIsActiveMaintOutput(t *testing.T) {
	// is-active may print "activating"/"maint" with non-zero but NOT exit 3/4 —
	// treat as not-active without swallowing the cause only for 3/4. Here exit 1
	// is neither 3 nor 4 → propagate (не маскируем как inactive).
	out, err := exec.Command("sh", "-c", "echo activating; exit 1").Output()
	active, rerr := interpretIsActive(out, err)
	if active {
		t.Error("exit 1: active=true, want false")
	}
	if rerr == nil {
		t.Error("exit 1 (neither 3 nor 4): err=nil, want non-nil (propagated)")
	}
}

// =====================================================================
// Cycle F: latestBackup / backupFileNames — honest lex-latest selection
// =====================================================================

func TestLatestBackupSelectsLexLatest(t *testing.T) {
	names := []string{
		"xkit-panel-backup-2026-12-01.tar.gz",
		"xkit-panel-backup-2026-12-10.tar.gz",
		"xkit-panel-backup-2026-11-20.tar.gz",
	}
	got := latestBackup(names)
	if got != "xkit-panel-backup-2026-12-10.tar.gz" {
		t.Errorf("latestBackup = %q, want lex-latest 2026-12-10", got)
	}
}

func TestLatestBackupEmpty(t *testing.T) {
	if got := latestBackup(nil); got != "" {
		t.Errorf("latestBackup(nil) = %q, want empty", got)
	}
}

func TestLatestBackupSingle(t *testing.T) {
	got := latestBackup([]string{"only.tar.gz"})
	if got != "only.tar.gz" {
		t.Errorf("latestBackup single = %q", got)
	}
}

func TestBackupFileNamesFilters(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "xkit-panel-backup-1.tar.gz"), []byte("x"), 0644)
	os.WriteFile(filepath.Join(dir, "other.txt"), []byte("x"), 0644)
	os.WriteFile(filepath.Join(dir, "xkit-panel-backup-2.tar.gz"), []byte("x"), 0644)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := backupFileNames(entries)
	sort.Strings(got)
	want := []string{"xkit-panel-backup-1.tar.gz", "xkit-panel-backup-2.tar.gz"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("backupFileNames = %v, want %v", got, want)
	}
}

// =====================================================================
// Cycle G: rescueRestore failure message — no false guarantee
// =====================================================================

// Прежний код ВСЕГДА печатал «Исходные данные и состояние сервисов восстановлены»
// даже при rollback errors / preflight failure. Убираем гарантию: конкретный err
// + safety только если создан.
func TestRestoreFailureMessageNoGuarantee(t *testing.T) {
	msg := restoreFailureMessage(fmt.Errorf("rollback failed: swap"), "/path/safety", false)
	if strings.Contains(msg, "восстановлены") {
		t.Errorf("failure message must NOT guarantee 'восстановлены': %q", msg)
	}
	if !strings.Contains(msg, "rollback failed: swap") {
		t.Errorf("failure message must contain concrete err: %q", msg)
	}
	if strings.Contains(msg, "Страховочный") {
		t.Errorf("safety line must NOT appear when safety not created: %q", msg)
	}
}

func TestRestoreFailureMessageSafetyIfCreated(t *testing.T) {
	msg := restoreFailureMessage(fmt.Errorf("preflight boom"), "/p/restore-safety", true)
	if !strings.Contains(msg, "Страховочный") {
		t.Errorf("safety line must appear when safety created: %q", msg)
	}
	if !strings.Contains(msg, "/p/restore-safety") {
		t.Errorf("safety path must be in message: %q", msg)
	}
	if strings.Contains(msg, "восстановлены") {
		t.Errorf("failure message must NOT guarantee 'восстановлены': %q", msg)
	}
}
