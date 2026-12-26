package xrayupdate

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const migrationVersion = "26.12.22"
const legacyConfig = `{"outbounds":[{"tag":"node-test","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":"11111111-2222-4333-8444-555555555555","encryption":"none"}]}]}}]}`

func migrationHarness(t *testing.T, version string) *harness {
	t.Helper()
	h := newHarnessVersion(t, version)
	if err := os.WriteFile(h.config, []byte(legacyConfig), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(h.config, 0640); err != nil {
		t.Fatal(err)
	}
	return h
}

func contents(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestMigrateBeforeStop(t *testing.T) {
	h := migrationHarness(t, migrationVersion)
	out, err := h.runVersion(t, migrationVersion)
	if err != nil || out != migrationVersion+"\n" {
		t.Fatalf("update: %v %q", err, out)
	}
	cfg := contents(t, h.config)
	if !json.Valid(cfg) || bytes.Contains(cfg, []byte(`"vnext"`)) || !bytes.Contains(cfg, []byte(`"id"`)) {
		t.Fatal("legacy config not migrated")
	}
	if st, err := os.Stat(h.config); err != nil || st.Mode().Perm() != 0640 {
		t.Fatal("changed permissions")
	}
	if !bytes.Equal(contents(t, h.bin), h.new) {
		t.Fatal("binary not installed")
	}
	calls := string(contents(t, h.log))
	before, after, ok := strings.Cut(calls, "systemctl ['stop'")
	digest := fmt.Sprintf(" %x", sha256.Sum256(cfg))
	if !ok || !strings.Contains(before, "tested 1.0.0"+digest) || !strings.Contains(before, "tested "+migrationVersion+digest) || !strings.Contains(after, "tested "+migrationVersion+digest) {
		t.Fatal("missing compatibility check before stop or second check after stop")
	}
	dirs, _ := filepath.Glob(filepath.Join(filepath.Dir(h.bin), ".xkit-xray-update-*"))
	if len(dirs) != 1 || string(contents(t, filepath.Join(dirs[0], "config.json"))) != legacyConfig || !bytes.Equal(contents(t, filepath.Join(dirs[0], "previous")), h.old) {
		t.Fatal("originals not backed up")
	}
	st, err := os.Stat(h.config)
	if err != nil {
		t.Fatal(err)
	}
	if out, err = h.runVersion(t, migrationVersion); err != nil {
		t.Fatalf("repeat: %v %q", err, out)
	}
	if now, e := os.Stat(h.config); e != nil || !os.SameFile(st, now) || !bytes.Equal(contents(t, h.config), cfg) {
		t.Fatal("unchanged config rewritten")
	}
}

func TestMigrationPrerequisites(t *testing.T) {
	for _, tc := range []struct{ version, reject, want string }{
		{migrationVersion, "1.0.0", "previous Xray rejects"},
		{migrationVersion, migrationVersion, "candidate rejects"},
		{"27.1.1", "convert", "cannot migrate"},
	} {
		t.Run(tc.reject, func(t *testing.T) {
			h := migrationHarness(t, tc.version)
			if tc.reject == "convert" {
				if err := os.WriteFile(h.config, []byte(`{"outbounds":[{"tag":"secret-value","protocol":"vless","settings":{"vnext":[{},{}]}}]}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := contents(t, h.config)
			t.Setenv("XRAY_REJECT", tc.reject)
			out, err := h.runVersion(t, tc.version)
			if err == nil || !strings.Contains(out, tc.want) || strings.Contains(out, "secret-") {
				t.Fatalf("refusal: %v %q", err, out)
			}
			h.assertOld(t)
			h.assertNoStop(t)
			if !bytes.Equal(contents(t, h.config), before) {
				t.Fatal("config overwritten")
			}
		})
	}
}

func TestMigrationRollback(t *testing.T) {
	for _, tc := range []struct {
		env, value string
		rc         int
		state      string
	}{
		{"XRAY_REJECT", "latest", 1, "active"},
		{"XRAY_FAIL_NEWSTART", "1", 23, "active"},
		{"XRAY_FAIL_ALLSTART", "1", 73, "inactive"},
	} {
		t.Run(tc.env, func(t *testing.T) {
			h := migrationHarness(t, migrationVersion)
			st, err := os.Stat(h.config)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv(tc.env, tc.value)
			out, err := h.runVersion(t, migrationVersion)
			if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != tc.rc || !strings.Contains(out, "rollback:") {
				t.Fatalf("rollback: %v %q", err, out)
			}
			h.assertOld(t)
			if now, e := os.Stat(h.config); e != nil || !os.SameFile(st, now) || string(contents(t, h.config)) != legacyConfig || string(contents(t, h.state)) != tc.state {
				t.Fatal("config or service not restored")
			}
		})
	}
}

func TestMigrationDoesNotOverwriteConcurrentConfig(t *testing.T) {
	for _, when := range []string{"preflight", "stop", "start", "same", "recovery"} {
		t.Run(when, func(t *testing.T) {
			h := migrationHarness(t, migrationVersion)
			t.Setenv("XRAY_RACE", when)
			if when == "recovery" {
				t.Setenv("XRAY_FAIL_NEWSTART", "1")
			}
			out, err := h.runVersion(t, migrationVersion)
			if err == nil || !strings.Contains(out, "config changed") {
				t.Fatalf("concurrent edit ignored: %v %q", err, out)
			}
			h.assertOld(t)
			if when == "preflight" {
				h.assertNoStop(t)
			}
			if when == "same" {
				other, err := os.Stat(filepath.Join(h.root, "other"))
				if err != nil {
					t.Fatal(err)
				}
				if st, e := os.Stat(h.config); e != nil || !os.SameFile(st, other) {
					t.Fatal("same-byte edit overwritten")
				}
			} else if string(contents(t, h.config)) != "other" {
				t.Fatal("concurrent edit overwritten")
			}
			if when == "start" || when == "same" || when == "recovery" {
				if err.(*exec.ExitError).ExitCode() != 73 || strings.Contains(out, "state restored") {
					t.Fatal("false rollback success")
				}
			}
		})
	}
}

func TestMigrationFlatConfigChangedAtStopDoesNotRestart(t *testing.T) {
	h := newHarnessVersion(t, migrationVersion)
	const flat = `{"outbounds":[{"protocol":"vless","settings":{"address":"127.0.0.1","port":443,"id":"11111111-2222-4333-8444-555555555555","encryption":"none"}}]}`
	if err := os.WriteFile(h.config, []byte(flat), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XRAY_RACE", "stop")
	out, err := h.runVersion(t, migrationVersion)
	if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 73 || strings.Contains(out, "state restored") {
		t.Fatalf("rollback: %v %q", err, out)
	}
	h.assertOld(t)
	if string(contents(t, h.config)) != "other" {
		t.Fatal("concurrent edit overwritten")
	}
	if strings.Contains(string(contents(t, h.log)), "systemctl ['start'") || string(contents(t, h.state)) != "inactive" {
		t.Fatal("restarted with unverified config")
	}
}

func TestOlderReleaseSkipsMigration(t *testing.T) {
	h := migrationHarness(t, "26.12.21")
	if out, err := h.runVersion(t, "26.12.21"); err != nil || string(contents(t, h.config)) != legacyConfig {
		t.Fatalf("old path: %v %q", err, out)
	}
}

// Optional offline compatibility check. Only version and run -test are real.
func TestMigrationRealCores(t *testing.T) {
	old, next := os.Getenv("XKIT_XRAY_OLD_BIN"), os.Getenv("XKIT_XRAY_NEW_BIN")
	if old == "" || next == "" {
		t.Skip("set XKIT_XRAY_OLD_BIN and XKIT_XRAY_NEW_BIN to test local 26.11.9 and 26.12.22")
	}
	h := migrationHarness(t, migrationVersion)
	h.old = contents(t, old)
	h.new = contents(t, next)
	if err := os.WriteFile(h.bin, h.old, 0755); err != nil {
		t.Fatal(err)
	}
	h.archive(t, h.new, false)
	test := func(bin string) error { return exec.Command(bin, "run", "-test", "-config", h.config).Run() }
	if test(old) != nil || test(next) == nil {
		t.Fatal("expected legacy config accepted only by old core")
	}
	if out, err := h.runVersion(t, migrationVersion); err != nil || out != migrationVersion+"\n" {
		t.Fatalf("migration: %v %q", err, out)
	}
	if !bytes.Equal(contents(t, h.bin), h.new) || test(old) != nil || test(h.bin) != nil {
		t.Fatal("migrated config incompatible")
	}
}

func TestMigrationRaceAtExchange(t *testing.T) {
	// Inject a writer between the final check and the actual Linux syscall.
	for _, op := range []string{"apply", "rollback"} {
		t.Run(op, func(t *testing.T) {
			h := migrationHarness(t, migrationVersion)
			if op == "rollback" {
				t.Setenv("XRAY_FAIL_NEWSTART", "1")
			}
			script, err := ScriptWithOptions(migrationVersion, h.opts)
			if err != nil {
				t.Fatal(err)
			}
			const needle = "def exchange():"
			script = strings.Replace(script, needle, needle+`
    if op == "`+op+`" and not hasattr(exchange,"done"):
        exchange.done = True
        with open(live,"wb") as writer: writer.write(b"other")`, 1)
			out, err := exec.Command("/bin/bash", "-c", script).CombinedOutput()
			if err == nil || !bytes.Contains(out, []byte("config changed")) || string(contents(t, h.config)) != "other" {
				t.Fatalf("lost edit at exchange: %v %q", err, out)
			}
			h.assertOld(t)
		})
	}
}

func TestMigrationFailedBinaryRollbackKeepsCompatibleConfig(t *testing.T) {
	h := migrationHarness(t, migrationVersion)
	t.Setenv("XRAY_RACE", "lost-backup")
	out, err := h.runVersion(t, migrationVersion)
	if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 73 || !strings.Contains(out, "binary restoration failed") {
		t.Fatalf("rollback: %v %q", err, out)
	}
	if !bytes.Equal(contents(t, h.bin), h.new) || bytes.Contains(contents(t, h.config), []byte(`"vnext"`)) || string(contents(t, h.state)) != "inactive" {
		t.Fatal("legacy config restored under new core")
	}
}
